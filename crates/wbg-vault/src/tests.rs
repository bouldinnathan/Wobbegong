use super::*;
use std::fs;
use tempfile::TempDir;

const DISK_CANARIES: &[&[u8]] = &[
    b"CANARY_ACCOUNT_ALIAS_ALPHA_9911",
    b"CANARY_IDENTITY_SECRET_KEY_BYTES_8822",
    b"CANARY_ROUTE_SECRET_BLOB_7733",
    b"CANARY_SIGNED_PREKEY_SECRET_6644",
    b"CANARY_ONETIME_PREKEY_SECRET_5555",
    b"CANARY_CONTACT_ALIAS_BOB_4466",
    b"CANARY_CONTACT_DHT_CAP_SECRET_3377",
    b"CANARY_DOUBLE_RATCHET_STATE_2288",
    b"CANARY_SPACE_SECRET_CLUB_1199",
    b"CANARY_HOUSE_RULES_3124",
    b"CANARY_EPOCH_KEY_SECRET_0011",
    b"CANARY_CHANNEL_NAME_OPS_2233",
    b"CANARY_SENDER_KEY_CHAIN_3344",
    b"CANARY_TOP_SECRET_MESSAGE_BODY_4455",
    b"CANARY_ATTACHMENT_MEDIA_KEY_5566",
    b"CANARY_UNFURLED_EMBED_TITLE_6677",
    b"CANARY_OUTBOX_PACKET_7788",
];

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn sample_account(alias: &str, seq_floor: u64) -> LocalAccountRecord {
    LocalAccountRecord {
        account_id: "WBG0:acct_alice_self_certifying_id".to_string(),
        alias: alias.to_string(),
        identity_seed_or_keys_blob: b"CANARY_IDENTITY_SECRET_KEY_BYTES_8822".to_vec(),
        route_secret_blob: b"CANARY_ROUTE_SECRET_BLOB_7733".to_vec(),
        local_seq_floor: seq_floor,
        created_at_ms: 1_700_000_000_000,
    }
}

#[test]
fn account_setup_resumes_from_matching_prepared_salt() {
    let dir = TempDir::new().unwrap();
    let path = dir.path();
    let marker = path.join(".vault-setup-salt");
    let salt_path = path.join(VAULT_SALT_FILENAME);
    let salt = [17; VAULT_SALT_LEN];
    let passphrase = b"setup-retry-fixture";
    let account = sample_account("Setup retry", 1);
    let key = PreKeyRecord {
        prekey_id: 1,
        kind: PreKeyKind::Signed,
        secret_bytes: vec![0x22; 32],
        public_bytes: vec![0x33; 32],
        sig_bytes: vec![0x44; 64],
        consumed: false,
    };
    fs::write(&salt_path, salt).unwrap();
    assert_eq!(VaultDb::inspect_files(path), VaultFiles::Invalid);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&salt_path, &marker).unwrap();
        assert_eq!(VaultDb::inspect_files(path), VaultFiles::Invalid);
        fs::remove_file(&marker).unwrap();
    }
    fs::write(&marker, [19; VAULT_SALT_LEN]).unwrap();
    assert_eq!(VaultDb::inspect_files(path), VaultFiles::Invalid);
    assert!(matches!(
        VaultDb::create_initialized(path, passphrase, &account, std::slice::from_ref(&key)),
        Err(VaultError::AlreadyExists)
    ));
    assert_eq!(fs::read(&salt_path).unwrap(), salt);
    assert!(!path.join(VAULT_DB_FILENAME).exists());

    // This is the on-disk state if setup stops after publishing the salt.
    fs::write(&marker, salt).unwrap();
    assert_eq!(VaultDb::inspect_files(path), VaultFiles::Missing);
    assert!(matches!(
        VaultDb::open_existing(path, passphrase),
        Err(VaultError::NotInitialized)
    ));
    let vault = VaultDb::create_initialized(path, passphrase, &account, std::slice::from_ref(&key))
        .unwrap();
    assert_eq!(vault.get_local_account().unwrap().unwrap(), account);
    assert_eq!(vault.list_prekeys().unwrap(), vec![key.clone()]);
    assert_eq!(fs::read(&salt_path).unwrap(), salt);
    assert!(!marker.exists());
    drop(vault);

    // A stop after publishing the database can leave the marker behind.
    fs::write(&marker, salt).unwrap();
    assert_eq!(VaultDb::inspect_files(path), VaultFiles::Found);
    assert!(matches!(
        VaultDb::create_initialized(path, passphrase, &account, &[]),
        Err(VaultError::AlreadyExists)
    ));
    assert!(matches!(
        VaultDb::open_existing(path, b"wrong-passphrase"),
        Err(VaultError::InvalidPassphrase)
    ));
    assert!(marker.exists());
    let reopened = VaultDb::open_existing(path, passphrase).unwrap();
    assert_eq!(reopened.get_local_account().unwrap().unwrap(), account);
    assert_eq!(reopened.list_prekeys().unwrap(), vec![key]);
    assert!(!marker.exists());
}

fn sample_message(
    id: &str,
    scope_kind: MessageScopeKind,
    scope_id: &str,
    body: &str,
) -> MessageRecord {
    MessageRecord {
        message_id: id.to_string(),
        scope_kind,
        scope_id: scope_id.to_string(),
        thread_root_id: None,
        reply_to_id: None,
        sender_id: "WBG0:acct_alice_self_certifying_id".to_string(),
        sender_alias: "alice".to_string(),
        body: body.to_string(),
        attachments_json: r#"[{"blob_cid":"aa","media_key":"CANARY_ATTACHMENT_MEDIA_KEY_5566"}]"#
            .to_string(),
        embed_json: r#"{"title":"CANARY_UNFURLED_EMBED_TITLE_6677"}"#.to_string(),
        receipt_state: ReceiptState::QueuedLocal,
        deleted: false,
        edited_at_ms: None,
        created_at_ms: 1_700_000_010_000,
    }
}

fn populate_canary_vault(vault: &VaultDb) {
    vault
        .put_local_account(&sample_account("CANARY_ACCOUNT_ALIAS_ALPHA_9911", 7))
        .expect("put local_account");
    vault
        .put_prekey(&PreKeyRecord {
            prekey_id: 1,
            kind: PreKeyKind::Signed,
            secret_bytes: b"CANARY_SIGNED_PREKEY_SECRET_6644".to_vec(),
            public_bytes: vec![0x11; 32],
            sig_bytes: vec![0x22; 64],
            consumed: false,
        })
        .expect("put signed prekey");
    vault
        .put_prekey(&PreKeyRecord {
            prekey_id: 1,
            kind: PreKeyKind::OneTime,
            secret_bytes: b"CANARY_ONETIME_PREKEY_SECRET_5555".to_vec(),
            public_bytes: vec![0x33; 32],
            sig_bytes: Vec::new(),
            consumed: false,
        })
        .expect("put one-time prekey");
    vault
        .upsert_contact(&ContactRecord {
            contact_id: "WBG0:bob_id".to_string(),
            alias: "CANARY_CONTACT_ALIAS_BOB_4466".to_string(),
            descriptor_cbor: vec![0xa1, 0x01, 0x02],
            safety_code: "12345-67890-11111-22222-33333-44444-55555-66666-77777-88888-99999-00000"
                .to_string(),
            verified: true,
            route_blob: vec![0x99; 48],
            dht_record_cap_opt: Some(b"CANARY_CONTACT_DHT_CAP_SECRET_3377".to_vec()),
            updated_at_ms: 1_700_000_001_000,
        })
        .expect("upsert contact");
    vault
        .put_dm_session(&DmSessionRecord {
            contact_id: "WBG0:bob_id".to_string(),
            ratchet_state_bytes: b"CANARY_DOUBLE_RATCHET_STATE_2288".to_vec(),
            updated_at_ms: 1_700_000_002_000,
        })
        .expect("put dm_session");
    vault
        .put_space(&SpaceRecord {
            space_id: "space-alpha".to_string(),
            name: "CANARY_SPACE_SECRET_CLUB_1199".to_string(),
            owner_id: "WBG0:acct_alice_self_certifying_id".to_string(),
            epoch: 0,
            epoch_key_bytes: b"CANARY_EPOCH_KEY_SECRET_0011____".to_vec(),
            dht_cap: vec![0x55; 64],
            member_ids_json: r#"["WBG0:acct_alice_self_certifying_id","WBG0:bob_id"]"#.to_string(),
            revoked_ids_json: "[]".to_string(),
            created_at_ms: 1_700_000_003_000,
            house_rules_v1: Some("CANARY_HOUSE_RULES_3124".into()),
        })
        .expect("put space");
    vault
        .put_channel(&ChannelRecord {
            channel_id: "chan-ops".to_string(),
            space_id: "space-alpha".to_string(),
            name: "CANARY_CHANNEL_NAME_OPS_2233".to_string(),
            kind: ChannelKind::Text,
            created_at_ms: 1_700_000_004_000,
        })
        .expect("put channel");
    vault
        .put_sender_key(&SenderKeyRecord {
            space_id: "space-alpha".to_string(),
            channel_id: "chan-ops".to_string(),
            epoch: 0,
            author_id: "WBG0:acct_alice_self_certifying_id".to_string(),
            state_bytes: b"CANARY_SENDER_KEY_CHAIN_3344".to_vec(),
            updated_at_ms: 1_700_000_005_000,
        })
        .expect("put sender_key");
    assert!(
        vault
            .put_message(&sample_message(
                "msg-canary-1",
                MessageScopeKind::Dm,
                "WBG0:bob_id",
                "CANARY_TOP_SECRET_MESSAGE_BODY_4455",
            ))
            .expect("put message")
    );
    vault
        .enqueue_outbox(&OutboxEntry {
            entry_id: "outbox-1".to_string(),
            target_id: "WBG0:bob_id".to_string(),
            packet_bytes: b"CANARY_OUTBOX_PACKET_7788".to_vec(),
            attempts: 0,
            next_retry_ms: 1_700_000_006_000,
            created_at_ms: 1_700_000_006_000,
        })
        .expect("enqueue outbox");
}

#[test]
fn sqlcipher_in_memory_and_constants_smoke() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    let vault = VaultDb::open_in_memory(b"in-memory-passphrase").expect("open in-memory vault");
    let cipher_ver = vault.cipher_version().expect("query cipher_version");
    assert!(!cipher_ver.is_empty());
    assert_eq!(DEFAULT_BLOCKSTORE_QUOTA_BYTES, 268_435_456);
    assert_eq!(DEFAULT_MAX_CHUNK_BYTES, 66_000);

    let key = |n: u8| URL_SAFE_NO_PAD.encode([n; 32]);
    assert!(vault.relay_storage_groups().unwrap().is_empty());
    assert!(
        vault
            .set_relay_storage_group(&format!("{}=", key(1)), 1)
            .is_err()
    );
    assert!(vault.set_relay_storage_group(&key(1), 33).is_err());
    for n in 1..=128 {
        vault.set_relay_storage_group(&key(n), 1).unwrap();
    }
    assert!(vault.set_relay_storage_group(&key(129), 1).is_err());
    let groups = vault.set_relay_storage_group(&key(1), 32).unwrap();
    assert_eq!(groups.len(), 128);
    assert_eq!(groups[&key(1)], 32);
    assert!(!groups.contains_key(&key(129)));
    vault.set_relay_storage_group(&key(1), 0).unwrap();
    let groups = vault.set_relay_storage_group(&key(129), 2).unwrap();
    assert!(!groups.contains_key(&key(1)));
    assert_eq!(groups, vault.relay_storage_groups().unwrap());
}

#[test]
fn sqlcipher_raw_disk_file_contains_zero_plaintext_canaries() {
    let dir = TempDir::new().expect("create tempdir");
    let passphrase = b"correct-horse-battery-staple-wbg0";
    let db_path = dir.path().join(VAULT_DB_FILENAME);
    let salt_path = dir.path().join(VAULT_SALT_FILENAME);
    let scope;

    {
        let vault = VaultDb::open(dir.path(), passphrase).expect("open on-disk vault");
        populate_canary_vault(&vault);
        vault
            .schedule_relay_repair("msg-canary-1", 0, "old-router", &[7; 32], 123)
            .unwrap()
            .unwrap();
        let job = vault.list_relay_repairs().unwrap().remove(0);
        assert!(
            vault
                .set_repair_standby(&job, Some("spare-router"))
                .unwrap()
        );
        assert!(
            !vault
                .set_repair_standby(&job, Some("changed-router"))
                .unwrap()
        );
        scope = vault.media_preference_scope().unwrap();
        let other = VaultDb::open_in_memory(passphrase).unwrap();
        populate_canary_vault(&other);
        assert_ne!(other.media_preference_scope().unwrap(), scope);
        vault
            .remember_verified_dm_route("WBG0:bob_id", 15, b"current route")
            .unwrap();

        let live_bytes = fs::read(&db_path).expect("read live vault.db");
        assert!(live_bytes.len() >= 4096);
        assert_ne!(&live_bytes[..16], b"SQLite format 3\0");
        for canary in DISK_CANARIES {
            assert!(!contains_subslice(&live_bytes, canary));
        }
    }

    assert!(VaultDb::exists(dir.path()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&salt_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    let closed_bytes = fs::read(&db_path).expect("read closed vault.db");
    let salt_bytes = fs::read(&salt_path).expect("read vault.salt");
    assert_eq!(salt_bytes.len(), VAULT_SALT_LEN);
    for canary in DISK_CANARIES {
        assert!(!contains_subslice(&closed_bytes, canary));
        assert!(!contains_subslice(&salt_bytes, canary));
    }

    let reopened = VaultDb::open_existing(dir.path(), passphrase).expect("reopen vault");
    assert_eq!(reopened.media_preference_scope().unwrap(), scope);
    let schedule = || reopened.list_relay_repairs().unwrap().remove(0);
    let old = schedule();
    assert_eq!(old.standby_relay.as_deref(), Some("spare-router"));
    assert_eq!(old.next_check_ms, 123);
    assert!(reopened.set_repair_standby(&old, None).unwrap());
    assert!(
        reopened
            .set_repair_standby(&schedule(), Some("spare-router"))
            .unwrap()
    );
    assert!(!reopened.has_repair_standby(&old).unwrap());
    assert!(!reopened.promote_repair_standby(&old, 500, None).unwrap());
    let current = schedule();
    assert!(
        reopened
            .promote_repair_standby(&current, 501, Some(999))
            .unwrap()
    );
    let promoted = schedule();
    assert_eq!(promoted.id, old.id);
    assert_eq!(promoted.relay_spec, "spare-router");
    assert_eq!(promoted.expires_at_ms, Some(999));
    assert!(promoted.standby_relay.is_none());
    assert!(!reopened.has_repair_standby(&current).unwrap());
    assert!(
        reopened
            .set_repair_standby(&promoted, Some("old-router"))
            .unwrap()
    );
    let armed = schedule();
    reopened.set_dm_blocked("WBG0:bob_id", true).unwrap();
    reopened.set_dm_blocked("WBG0:bob_id", false).unwrap();
    assert!(!reopened.has_repair_standby(&armed).unwrap());
    assert!(schedule().standby_relay.is_none());
    reopened
        .remember_verified_dm_route("WBG0:bob_id", 14, b"old route")
        .unwrap();
    reopened
        .remember_verified_dm_route("WBG0:bob_id", 15, b"equal sequence")
        .unwrap();
    assert_eq!(
        reopened.verified_dm_route("WBG0:bob_id").unwrap(),
        Some((15, b"current route".to_vec()))
    );
    let acct = reopened.get_local_account().unwrap().unwrap();
    assert_eq!(acct.alias, "CANARY_ACCOUNT_ALIAS_ALPHA_9911");
    assert_eq!(acct.local_seq_floor, 7);
    let msg = reopened.get_message("msg-canary-1").unwrap().unwrap();
    assert_eq!(msg.body, "CANARY_TOP_SECRET_MESSAGE_BODY_4455");
}

#[cfg(target_os = "linux")]
#[test]
fn offline_verification_checks_all_pages_without_changing_the_vault() {
    use crate::vault::SNAPSHOT_SALT_FILENAME;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = TempDir::new().unwrap();
    let path = dir.path();
    let db = path.join(VAULT_DB_FILENAME);
    let salt_path = path.join(VAULT_SALT_FILENAME);
    let passphrase = b"offline-verification-fixture";
    let snapshot = || {
        fs::read_dir(path)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                let mode = entry.metadata().unwrap().permissions().mode();
                (entry.file_name(), (mode, fs::read(entry.path()).unwrap()))
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let verify = || {
        let before = snapshot();
        let result = VaultDb::verify_offline(path, passphrase);
        assert!(snapshot() == before, "verification changed the profile");
        result
    };

    drop(VaultDb::create_new(path, passphrase).unwrap());
    assert!(matches!(verify(), Err(VaultError::NoLocalAccount)));
    let vault = VaultDb::open_existing(path, passphrase).unwrap();
    populate_canary_vault(&vault);
    let mut live = sample_message("live", MessageScopeKind::Dm, "WBG0:bob_id", "fixture");
    live.sender_id.clone_from(&live.scope_id);
    live.attachments_json = r#"[{"blob_cid":"live"}]"#.into();
    vault
        .set_dm_retention(&live.scope_id, 1, 0)
        .unwrap()
        .unwrap();
    vault.put_message(&live).unwrap();
    let mut overdue = live.clone();
    overdue.message_id = "overdue".into();
    overdue.attachments_json = r#"[{"blob_cid":"expired"},{"blob_cid":"live"}]"#.into();
    vault.put_message(&overdue).unwrap();
    vault.backdate_dm_expiration(&overdue.message_id, 1_000);
    drop(vault);
    // Expiry has passed without any cleanup. The newer row cannot authorize
    // either file or crowd the live grant and the older canary out of the scan.
    let before = snapshot();
    let mut files = Vec::new();
    let truncated = VaultDb::verify_offline_dm_attachments(path, passphrase, None, 2, |raw| {
        let item: serde_json::Value = serde_json::from_str(raw).unwrap();
        files.push(item["blob_cid"].as_str().unwrap().to_owned());
        Ok(())
    })
    .unwrap();
    assert_eq!(files, ["live", "aa"]);
    assert!(!truncated);
    assert!(
        snapshot() == before,
        "offline scan modified the timed vault"
    );
    // Bare verification still accepts a legacy nonempty account record.
    verify().unwrap();
    let expected = wbg_crypto::AccountId([17; 32]);
    let salt: [u8; VAULT_SALT_LEN] = fs::read(&salt_path).unwrap().try_into().unwrap();
    // Simulate an older schema. A normal unlock would create the missing
    // table, delete the leftover setup marker and reset permissions.
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let key = derive_vault_key(passphrase, &salt).unwrap();
        let raw_key = crate::kdf::format_sqlcipher_raw_key(&key);
        conn.pragma_update(None, "key", raw_key.as_str()).unwrap();
        conn.execute(
            "UPDATE local_account SET account_id = ?1 WHERE singleton_id = 1",
            [expected.to_wbg0_string()],
        )
        .unwrap();
        // A deleted message may still have stale references in an older backup.
        conn.execute(
            "UPDATE messages SET sender_id = scope_id, deleted = 1
             WHERE message_id IN ('msg-canary-1', 'overdue')",
            [],
        )
        .unwrap();
        conn.execute_batch(
            "DROP TABLE linked_routers; DROP TABLE media_preference_scope;
             DROP TRIGGER schedule_new_dm_expiration; DROP TRIGGER cancel_deleted_dm_expiration;
             DROP TABLE dm_expirations; DROP TABLE dm_retention; DROP TABLE dm_retention_revision;",
        )
        .unwrap();
    }
    fs::write(path.join(".vault-setup-salt"), salt).unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o400)).unwrap();
    verify().unwrap();
    let before = snapshot();
    VaultDb::verify_offline_with_account(path, passphrase, Some(&expected)).unwrap();
    assert!(matches!(
        VaultDb::verify_offline_with_account(path, passphrase, Some(&wbg_crypto::AccountId([18; 32]))),
        Err(VaultError::InvalidInput(reason)) if reason == "vault account mismatch"
    ));
    assert!(matches!(
        VaultDb::verify_offline_dm_attachments(path, passphrase, Some(&wbg_crypto::AccountId([18; 32])), 1,
            |_| panic!("visited media for the wrong account")),
        Err(VaultError::InvalidInput(reason)) if reason == "vault account mismatch"
    ));
    let mut visited = 0;
    let truncated =
        VaultDb::verify_offline_dm_attachments(path, passphrase, Some(&expected), 1, |raw| {
            assert!(raw == r#"{"blob_cid":"live"}"#);
            visited += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(visited, 1);
    assert!(!truncated, "deleted attachment was included");
    assert!(snapshot() == before, "account matching changed the profile");

    // Only the stopped verifier may use a snapshot. Restoring the ordinary
    // salt alongside it or losing the database must never enable writes.
    let saved = path.join(SNAPSHOT_SALT_FILENAME);
    let check_inactive = || {
        let files = snapshot();
        assert_eq!(VaultDb::inspect_files(path), VaultFiles::Invalid);
        assert!(!VaultDb::exists(path));
        assert!(VaultDb::open(path, passphrase).is_err());
        assert!(VaultDb::open_existing(path, passphrase).is_err());
        assert!(VaultDb::create_new(path, passphrase).is_err());
        assert!(
            VaultDb::create_initialized(path, passphrase, &sample_account("New", 1), &[]).is_err()
        );
        assert!(VaultDb::change_passphrase_offline(path, passphrase, b"replacement").is_err());
        assert!(snapshot() == files, "a live operation changed the snapshot");
    };
    assert_eq!(
        VaultDb::offline_salt_filename(path).unwrap(),
        VAULT_SALT_FILENAME
    );
    fs::rename(&salt_path, &saved).unwrap();
    assert_eq!(
        VaultDb::offline_salt_filename(path).unwrap(),
        SNAPSHOT_SALT_FILENAME
    );
    verify().unwrap();
    check_inactive();
    fs::write(&salt_path, salt).unwrap();
    assert!(verify().is_err());
    check_inactive();
    fs::remove_file(&salt_path).unwrap();
    let alias = path.join("alias");
    fs::rename(&db, &alias).unwrap();
    assert!(VaultDb::offline_salt_filename(path).is_err());
    check_inactive();
    fs::rename(&alias, &db).unwrap();
    fs::hard_link(&saved, &alias).unwrap();
    assert!(VaultDb::offline_salt_filename(path).is_err());
    fs::remove_file(&saved).unwrap();
    symlink(&alias, &saved).unwrap();
    assert!(VaultDb::offline_salt_filename(path).is_err());
    fs::remove_file(&saved).unwrap();
    fs::rename(&alias, &salt_path).unwrap();
    assert!(snapshot() == before);

    for suffix in ["-journal", "-wal", "-shm"] {
        let journal = path.join(format!("{VAULT_DB_FILENAME}{suffix}"));
        fs::write(&journal, b"pending").unwrap();
        assert!(matches!(verify(), Err(VaultError::InvalidInput(_))));
        fs::remove_file(journal).unwrap();
    }
    let mut swapped = salt;
    swapped[0] ^= 1;
    fs::write(&salt_path, swapped).unwrap();
    assert!(matches!(verify(), Err(VaultError::InvalidPassphrase)));
    fs::write(&salt_path, salt).unwrap();
    let mut damaged = fs::read(&db).unwrap();
    assert!(damaged.len() > 4096);
    let last_page = damaged.len() - 4096;
    damaged[last_page] ^= 1;
    fs::set_permissions(&db, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&db, damaged).unwrap();
    assert_eq!(VaultDb::inspect_files(path), VaultFiles::Found);
    assert!(verify().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn offline_passphrase_change_preserves_history_and_rejects_stale_credentials() {
    let dir = TempDir::new().unwrap();
    let path = dir.path();
    let db = path.join(VAULT_DB_FILENAME);
    let old = b"first-disposable-secret";
    let new = b"second-disposable-secret";
    let vault = VaultDb::create_new(path, old).unwrap();
    populate_canary_vault(&vault);
    let original = vault.get_local_account().unwrap().unwrap();
    let message = vault.get_message("msg-canary-1").unwrap().unwrap();
    drop(vault);
    let before = fs::read(&db).unwrap();
    let salt = fs::read(path.join(VAULT_SALT_FILENAME)).unwrap();
    assert!(matches!(
        VaultDb::change_passphrase_offline(path, b"wrong", new),
        Err(VaultError::InvalidPassphrase)
    ));
    let sidecar = path.join("vault.db-wal");
    fs::write(&sidecar, b"pending").unwrap();
    assert!(VaultDb::change_passphrase_offline(path, old, new).is_err());
    assert_eq!(fs::read(&sidecar).unwrap(), b"pending");
    fs::remove_file(sidecar).unwrap();
    assert_eq!(before, fs::read(&db).unwrap());
    VaultDb::change_passphrase_offline(path, old, new).unwrap();
    let after = fs::read(&db).unwrap();
    assert_ne!(before, after);
    assert_eq!(salt, fs::read(path.join(VAULT_SALT_FILENAME)).unwrap());
    assert!(
        DISK_CANARIES
            .iter()
            .all(|item| !contains_subslice(&after, item))
    );
    assert!(matches!(
        VaultDb::open_existing(path, old),
        Err(VaultError::InvalidPassphrase)
    ));
    let reopened = VaultDb::open_existing(path, new).unwrap();
    assert_eq!(reopened.get_local_account().unwrap().unwrap(), original);
    assert_eq!(
        reopened.get_message("msg-canary-1").unwrap().unwrap(),
        message
    );
    assert!(reopened.verify_passphrase(old).is_err());
    reopened.verify_passphrase(new).unwrap();
}

#[test]
fn wrong_passphrase_and_corrupted_salt_rejected_cleanly() {
    let dir = TempDir::new().expect("create tempdir");
    assert!(!VaultDb::exists(dir.path()));
    assert!(matches!(
        VaultDb::open_existing(dir.path(), b"any").unwrap_err(),
        VaultError::NotInitialized
    ));

    {
        let vault = VaultDb::create_new(dir.path(), b"right-passphrase").expect("create_new");
        vault
            .put_local_account(&sample_account("alice", 1))
            .expect("put account");
    }

    assert!(matches!(
        VaultDb::create_new(dir.path(), b"right-passphrase").unwrap_err(),
        VaultError::AlreadyExists
    ));
    assert!(matches!(
        VaultDb::open(dir.path(), b"wrong-passphrase").unwrap_err(),
        VaultError::InvalidPassphrase
    ));
    assert!(matches!(
        VaultDb::open_existing(dir.path(), b"wrong-passphrase").unwrap_err(),
        VaultError::InvalidPassphrase
    ));

    let salt_path = dir.path().join(VAULT_SALT_FILENAME);
    let orig_salt = fs::read(&salt_path).expect("read salt");
    let mut flipped_salt = orig_salt.clone();
    flipped_salt[0] ^= 0x01;
    fs::write(&salt_path, &flipped_salt).expect("write flipped salt");
    assert!(matches!(
        VaultDb::open_existing(dir.path(), b"right-passphrase").unwrap_err(),
        VaultError::InvalidPassphrase
    ));

    fs::write(&salt_path, b"short").expect("write short salt");
    assert!(matches!(
        VaultDb::open(dir.path(), b"right-passphrase").unwrap_err(),
        VaultError::CorruptVault(_)
    ));

    fs::write(&salt_path, &orig_salt).expect("restore salt");
    let ok_vault = VaultDb::open_existing(dir.path(), b"right-passphrase").expect("unlock");
    assert_eq!(
        ok_vault.get_local_account().unwrap().unwrap().alias,
        "alice"
    );
}

#[test]
fn invalid_locked_vault_candidates_fail_file_inspection() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join(VAULT_DB_FILENAME);
    fs::write(dir.path().join(VAULT_SALT_FILENAME), [0x23; VAULT_SALT_LEN]).unwrap();
    let mut plaintext = vec![0; 4096];
    plaintext[..16].copy_from_slice(b"SQLite format 3\0");
    for invalid in [vec![0x89; 512], vec![0; 4096], vec![0x89; 4097], plaintext] {
        fs::write(&db, &invalid).unwrap();
        assert_eq!(VaultDb::inspect_files(dir.path()), VaultFiles::Invalid);
        assert!(matches!(
            VaultDb::open_existing(dir.path(), b"fixture").unwrap_err(),
            VaultError::CorruptVault(_)
        ));
        assert_eq!(fs::read(&db).unwrap(), invalid);
    }
}

#[test]
fn open_existing_rejects_a_different_encrypted_database_before_migration() {
    let dir = TempDir::new().unwrap();
    let db = dir.path().join(VAULT_DB_FILENAME);
    let passphrase = b"encrypted database fixture";
    let salt = [0x23; VAULT_SALT_LEN];
    fs::write(dir.path().join(VAULT_SALT_FILENAME), salt).unwrap();
    {
        let conn = rusqlite::Connection::open(&db).unwrap();
        let key = derive_vault_key(passphrase, &salt).unwrap();
        let raw_key = crate::kdf::format_sqlcipher_raw_key(&key);
        conn.pragma_update(None, "key", raw_key.as_str()).unwrap();
        conn.execute_batch("CREATE TABLE unrelated_app (value TEXT);")
            .unwrap();
    }
    let before = fs::read(&db).unwrap();
    assert_eq!(VaultDb::inspect_files(dir.path()), VaultFiles::Found);
    let result = VaultDb::open_existing(dir.path(), passphrase);
    assert!(
        fs::read(&db).unwrap() == before,
        "unlock changed an unrelated database"
    );
    assert!(matches!(result, Err(VaultError::CorruptVault(_))));
}

#[test]
fn debug_implementations_redact_all_secret_fields() {
    let acct = sample_account("alice", 10);
    assert!(!format!("{acct:?}").contains("CANARY_IDENTITY"));
    assert!(!format!("{acct:?}").contains("CANARY_ROUTE"));

    let prekey = PreKeyRecord {
        prekey_id: 7,
        kind: PreKeyKind::Signed,
        secret_bytes: b"SECRET_PREKEY_MATERIAL".to_vec(),
        public_bytes: vec![1; 32],
        sig_bytes: vec![2; 64],
        consumed: false,
    };
    assert!(!format!("{prekey:?}").contains("SECRET_PREKEY_MATERIAL"));

    let contact = ContactRecord {
        contact_id: "c1".to_string(),
        alias: "bob".to_string(),
        descriptor_cbor: vec![1, 2],
        safety_code: "11111".to_string(),
        verified: false,
        route_blob: b"SECRET_ROUTE_BLOB".to_vec(),
        dht_record_cap_opt: Some(b"SECRET_DHT_CAP".to_vec()),
        updated_at_ms: 1,
    };
    let contact_dbg = format!("{contact:?}");
    assert!(!contact_dbg.contains("SECRET_ROUTE_BLOB"));
    assert!(!contact_dbg.contains("SECRET_DHT_CAP"));

    let session = DmSessionRecord {
        contact_id: "c1".to_string(),
        ratchet_state_bytes: b"SECRET_RATCHET_CHAIN".to_vec(),
        updated_at_ms: 1,
    };
    assert!(!format!("{session:?}").contains("SECRET_RATCHET_CHAIN"));

    let space = SpaceRecord {
        space_id: "s1".to_string(),
        name: "general".to_string(),
        owner_id: "o1".to_string(),
        epoch: 1,
        epoch_key_bytes: b"SECRET_EPOCH_KEY".to_vec(),
        dht_cap: b"SECRET_SPACE_CAP".to_vec(),
        member_ids_json: "[]".to_string(),
        revoked_ids_json: "[]".to_string(),
        created_at_ms: 1,
        house_rules_v1: Some("SECRET_HOUSE_RULES".into()),
    };
    let space_dbg = format!("{space:?}");
    assert!(!space_dbg.contains("SECRET_EPOCH_KEY"));
    assert!(!space_dbg.contains("SECRET_SPACE_CAP"));
    assert!(!space_dbg.contains("SECRET_HOUSE_RULES"));

    let msg = sample_message("m1", MessageScopeKind::Dm, "c1", "SECRET_BODY_TEXT");
    let msg_dbg = format!("{msg:?}");
    assert!(!msg_dbg.contains("SECRET_BODY_TEXT"));
    assert!(!msg_dbg.contains("CANARY_ATTACHMENT_MEDIA_KEY_5566"));
}

#[test]
fn local_seq_floor_and_concurrent_one_time_prekey_consumption() {
    let vault = VaultDb::open_in_memory(b"seq-and-prekey-test").expect("open");
    assert!(matches!(
        vault.local_seq_floor().unwrap_err(),
        VaultError::NoLocalAccount
    ));

    vault
        .put_local_account(&sample_account("alice", 100))
        .expect("put account");
    assert_eq!(vault.local_seq_floor().unwrap(), 100);
    assert_eq!(vault.next_local_seq().unwrap(), 101);
    assert_eq!(vault.next_local_seq().unwrap(), 102);
    assert_eq!(vault.bump_local_seq_floor(50).unwrap(), 152);
    assert!(matches!(
        vault.bump_local_seq_floor(u64::MAX).unwrap_err(),
        VaultError::CounterOverflow
    ));

    for (kind, id, sk) in [
        (PreKeyKind::Signed, 1u32, 0xAAu8),
        (PreKeyKind::OneTime, 1u32, 0xDDu8),
        (PreKeyKind::OneTime, 2u32, 0x77u8),
    ] {
        vault
            .put_prekey(&PreKeyRecord {
                prekey_id: id,
                kind,
                secret_bytes: vec![sk; 32],
                public_bytes: vec![0xBB; 32],
                sig_bytes: if kind == PreKeyKind::Signed {
                    vec![0xCC; 64]
                } else {
                    Vec::new()
                },
                consumed: false,
            })
            .expect("put prekey");
    }
    assert_eq!(vault.list_unconsumed_one_time_prekeys().unwrap().len(), 2);

    let first = vault.consume_one_time_prekey(1).unwrap().unwrap();
    assert!(first.consumed);
    assert_eq!(first.secret_bytes, vec![0xDD; 32]);
    assert!(vault.consume_one_time_prekey(1).unwrap().is_none());

    let persisted = vault.get_prekey(PreKeyKind::OneTime, 1).unwrap().unwrap();
    assert!(persisted.consumed);
    assert!(persisted.secret_bytes.is_empty());
    assert_eq!(
        vault.latest_signed_prekey().unwrap().unwrap().secret_bytes,
        vec![0xAA; 32]
    );

    let winners = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| vault.consume_one_time_prekey(2).unwrap()))
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(winners.len(), 1);
    assert_eq!(winners[0].secret_bytes, vec![0x77; 32]);
}

#[test]
fn contact_safety_code_constant_time_verification() {
    let vault = VaultDb::open_in_memory(b"contacts").expect("open");
    let code = "12345-67890-13579-24680-11223-33445-55667-77889-99001-22334-44556-66778";
    vault
        .upsert_contact(&ContactRecord {
            contact_id: "WBG0:peer_1".to_string(),
            alias: "Peer One".to_string(),
            descriptor_cbor: vec![0x01, 0x02],
            safety_code: code.to_string(),
            verified: false,
            route_blob: vec![0x10; 16],
            dht_record_cap_opt: None,
            updated_at_ms: 100,
        })
        .expect("upsert");

    assert!(
        !vault
            .verify_contact_safety_code("WBG0:peer_1", "00000-wrong", 200)
            .unwrap()
    );
    assert!(!vault.get_contact("WBG0:peer_1").unwrap().unwrap().verified);

    assert!(
        vault
            .verify_contact_safety_code("WBG0:peer_1", code, 300)
            .unwrap()
    );
    let verified = vault.get_contact("WBG0:peer_1").unwrap().unwrap();
    assert!(verified.verified);
    assert_eq!(verified.updated_at_ms, 300);
}

#[test]
fn spaces_channels_and_sender_keys_epoch_lifecycle() {
    let vault = VaultDb::open_in_memory(b"spaces").expect("open");
    let mut space = SpaceRecord {
        space_id: "sp-1".to_string(),
        name: "Ungovernable Guild".to_string(),
        owner_id: "WBG0:alice".to_string(),
        epoch: 0,
        epoch_key_bytes: vec![0x41; 32],
        dht_cap: vec![0x42; 48],
        member_ids_json: r#"["WBG0:alice","WBG0:peer_1","WBG0:mallory"]"#.to_string(),
        revoked_ids_json: "[]".to_string(),
        created_at_ms: 500,
        house_rules_v1: None,
    };
    vault.put_space(&space).expect("put space epoch 0");
    assert_eq!(space.member_ids().unwrap().len(), 3);

    for (cid, name, kind) in [
        ("ch-text", "general", ChannelKind::Text),
        ("ch-media", "clips", ChannelKind::Media),
        ("ch-voice", "lounge", ChannelKind::Voice),
    ] {
        vault
            .put_channel(&ChannelRecord {
                channel_id: cid.to_string(),
                space_id: "sp-1".to_string(),
                name: name.to_string(),
                kind,
                created_at_ms: 510,
            })
            .expect("put channel");
    }
    assert_eq!(vault.list_channels_for_space("sp-1").unwrap().len(), 3);

    vault
        .put_sender_key(&SenderKeyRecord {
            space_id: "sp-1".to_string(),
            channel_id: "ch-text".to_string(),
            epoch: 0,
            author_id: "WBG0:mallory".to_string(),
            state_bytes: vec![0x01; 64],
            updated_at_ms: 520,
        })
        .expect("sk epoch 0");

    space.epoch = 1;
    space.epoch_key_bytes = vec![0x99; 32];
    space.member_ids_json = r#"["WBG0:alice","WBG0:peer_1"]"#.to_string();
    space.revoked_ids_json = r#"["WBG0:mallory"]"#.to_string();
    vault.put_space(&space).expect("put space epoch 1");
    assert_eq!(space.revoked_ids().unwrap(), vec!["WBG0:mallory"]);

    vault
        .put_sender_key(&SenderKeyRecord {
            space_id: "sp-1".to_string(),
            channel_id: "ch-text".to_string(),
            epoch: 1,
            author_id: "WBG0:alice".to_string(),
            state_bytes: vec![0x02; 64],
            updated_at_ms: 600,
        })
        .expect("sk epoch 1");

    assert_eq!(vault.prune_sender_keys_before_epoch("sp-1", 1).unwrap(), 1);
    assert!(
        vault
            .get_sender_key("sp-1", "ch-text", 0, "WBG0:mallory")
            .unwrap()
            .is_none()
    );
    assert!(
        vault
            .get_sender_key("sp-1", "ch-text", 1, "WBG0:alice")
            .unwrap()
            .is_some()
    );
}

#[test]
fn space_revocation_preserves_only_independent_media_grants() {
    let vault = VaultDb::open_in_memory(b"space-media").unwrap();
    populate_canary_vault(&vault);
    let normalize = |cid: &str, key: &str| match (cid, key) {
        ("aa", "CANARY_ATTACHMENT_MEDIA_KEY_5566") => Some([1; 32]),
        ("bb", "other") => Some([2; 32]),
        ("cc", "post") => Some([4; 32]),
        ("dd", "shared") => Some([5; 32]),
        ("ee", "dm") => Some([6; 32]),
        _ => None,
    };
    let allowed = |id| vault.media_handle_allowed(&[id; 32], 0, normalize).unwrap();
    // Redaction removes the original key before a later Space removal can see it.
    let mut post = sample_message("post", MessageScopeKind::Channel, "chan-ops", "");
    post.attachments_json =
        r#"[null,{"blob_cid":"cc","media_key":"post"},{"blob_cid":"dd","media_key":"shared"}]"#
            .into();
    let mut dm = sample_message("dm", MessageScopeKind::Dm, "WBG0:bob_id", "");
    dm.attachments_json =
        r#"[{"blob_cid":"dd","media_key":"shared"},{"blob_cid":"ee","media_key":"dm"}]"#.into();
    vault.put_message(&post).unwrap();
    vault.put_message(&dm).unwrap();
    assert!(allowed(4) && allowed(5) && allowed(6));
    vault
        .apply_tombstone("post", &post.sender_id, 1_700_000_097_000, normalize)
        .unwrap();
    assert!(!allowed(4) && allowed(5) && allowed(6));
    vault
        .apply_tombstone("dm", &dm.sender_id, 1_700_000_098_000, normalize)
        .unwrap();
    assert!(!allowed(5) && !allowed(6));

    let mut original = sample_message("original", MessageScopeKind::Channel, "chan-ops", "");
    original.attachments_json = r#"[null,{"blob_cid":"aa","media_key":"CANARY_ATTACHMENT_MEDIA_KEY_5566"},{"blob_cid":"bb","media_key":"other"}]"#.into();
    vault.put_message(&original).unwrap();
    let mut malformed = sample_message("bad", MessageScopeKind::Channel, "chan-ops", "");
    malformed.attachments_json = "invalid".into();
    vault.put_message(&malformed).unwrap();

    let mut other = vault.get_space("space-alpha").unwrap().unwrap();
    other.space_id = "space-beta".into();
    vault.put_space(&other).unwrap();
    let mut channel = vault.get_channel("chan-ops").unwrap().unwrap();
    channel.space_id.clone_from(&other.space_id);
    channel.channel_id = "chan-other".into();
    vault.put_channel(&channel).unwrap();
    let mut second = sample_message("second", MessageScopeKind::Channel, "chan-other", "");
    second.attachments_json = r#"[{"blob_cid":"bb","media_key":"other"}]"#.into();
    vault.put_message(&second).unwrap();
    vault
        .record_space_revocation("space-alpha", 1, normalize)
        .unwrap();
    assert!(vault.get_message("original").unwrap().is_none());
    assert!(allowed(1) && allowed(2));
    assert!(!allowed(4) && !allowed(5) && !allowed(6));

    vault
        .apply_tombstone(
            "msg-canary-1",
            &original.sender_id,
            1_700_000_099_000,
            normalize,
        )
        .unwrap();
    assert!(!allowed(1));
    other.revoked_ids_json = "invalid".into();
    vault.put_space(&other).unwrap();
    assert!(!allowed(2));
    other.revoked_ids_json = serde_json::to_string(&[&original.sender_id]).unwrap();
    vault.put_space(&other).unwrap();
    assert!(!allowed(2));
    assert!(allowed(3));
}

#[test]
fn expired_dm_media_loses_access_before_cleanup_but_keeps_independent_grants() {
    let vault = VaultDb::open_in_memory(b"timed-attachments").unwrap();
    populate_canary_vault(&vault);
    let contact = "WBG0:bob_id";
    let normalize = |cid: &str, key: &str| match (cid, key) {
        ("shared", "first") => Some([1; 32]),
        ("private", "second") => Some([2; 32]),
        _ => None,
    };
    let mut permanent = sample_message("permanent", MessageScopeKind::Dm, contact, "");
    permanent.attachments_json = r#"[{"blob_cid":"shared","media_key":"first"}]"#.into();
    vault.put_message(&permanent).unwrap();
    vault.set_dm_retention(contact, 1, 0).unwrap().unwrap();
    let mut timed = sample_message("timed", MessageScopeKind::Dm, contact, "");
    timed.attachments_json = r#"[{"blob_cid":"shared","media_key":"first"},{"blob_cid":"private","media_key":"second"}]"#.into();
    vault.put_message(&timed).unwrap();
    let future = sample_message("future", MessageScopeKind::Dm, contact, "keep me");
    vault.put_message(&future).unwrap();
    let deadline = 1_000;
    vault.backdate_dm_expiration("timed", deadline);
    let due = i64::MAX as u64;
    let source = |id, at| vault.live_dm_attachment_source(id, at).unwrap().is_some();
    let allowed = |id, at| {
        vault
            .media_handle_allowed(&[id; 32], at, normalize)
            .unwrap()
    };
    assert!(source("timed", 0) && allowed(2, 0));
    assert!(!source("timed", due) && source("permanent", due));
    assert!(allowed(1, due) && !allowed(2, due) && allowed(3, due));
    assert!(!vault.get_message("timed").unwrap().unwrap().deleted);
    // Switch off before the cleanup worker runs. The future timer is
    // cancelled, but the due message cannot regain media or send an edit.
    let held = |at| {
        vault
            .dm_handoff_cancelled("edit", Some("dmedit:timed:10"), contact, at)
            .unwrap()
    };
    assert!(held(deadline) && !source("future", due));
    let (future_at, revision) = vault.dm_deadline("future").unwrap().unwrap();
    let off = vault.set_dm_retention(contact, 0, 1).unwrap().unwrap();
    assert!(deadline <= off.as_of_ms && off.as_of_ms < future_at);
    assert_eq!(revision + 1, off.revision);
    assert_eq!(vault.dm_deadline("future").unwrap(), None);
    assert_eq!(
        vault.dm_deadline("timed").unwrap(),
        Some((deadline, off.revision))
    );
    assert!(held(deadline) && !source("timed", deadline) && !allowed(2, deadline));
    assert!(source("future", due));
    assert_eq!(vault.expire_local_dms(due, normalize).unwrap().len(), 1);
    assert_eq!(vault.dm_deadline("timed").unwrap(), None);
    assert!(vault.get_message("timed").unwrap().unwrap().deleted);
    assert_eq!(vault.get_message("future").unwrap().unwrap(), future);
    assert!(allowed(1, due) && !allowed(2, due));
    vault
        .apply_tombstone("permanent", &permanent.sender_id, due, normalize)
        .unwrap();
    assert!(!allowed(1, due));
}

#[test]
fn private_dm_read_stays_local_after_restart_and_retry() {
    let dir = TempDir::new().unwrap();
    let password = b"local-read-test";
    let peer = "WBG0:bob_id";
    let vault = VaultDb::open(dir.path(), password).unwrap();
    populate_canary_vault(&vault);
    for id in ["private", "shared"] {
        let mut msg = sample_message(id, MessageScopeKind::Dm, peer, "a received message");
        msg.sender_id = peer.into();
        msg.receipt_state = ReceiptState::DeliveredToRecipient;
        vault.put_message(&msg).unwrap();
    }
    drop(vault);
    // Older files have no private-read table. A normal unlock adds it
    // without changing existing read state or requiring a new passphrase.
    {
        let salt = fs::read(dir.path().join(VAULT_SALT_FILENAME)).unwrap();
        let key = derive_vault_key(password, &salt.try_into().unwrap()).unwrap();
        let conn = rusqlite::Connection::open(dir.path().join(VAULT_DB_FILENAME)).unwrap();
        let raw_key = crate::kdf::format_sqlcipher_raw_key(&key);
        conn.pragma_update(None, "key", raw_key.as_str()).unwrap();
        conn.execute_batch("DROP TABLE dm_private_reads;").unwrap();
    }
    let vault = VaultDb::open_existing(dir.path(), password).unwrap();
    assert_eq!(vault.unread_dm_counts().unwrap().get(peer), Some(&2));
    vault.commit_dm_read("private", None).unwrap();
    assert_eq!(vault.unread_dm_counts().unwrap().get(peer), Some(&1));
    drop(vault);

    let vault = VaultDb::open_existing(dir.path(), password).unwrap();
    assert!(vault.dm_read_is_private("private").unwrap());
    assert!(!vault.dm_read_is_private("shared").unwrap());
    assert_eq!(
        vault.get_message("private").unwrap().unwrap().receipt_state,
        ReceiptState::ReadByRecipient
    );
    for id in ["private", "shared"] {
        let pending = OutboxEntry {
            entry_id: format!("ack-3:{id}"),
            target_id: peer.into(),
            packet_bytes: vec![1],
            attempts: 0,
            next_retry_ms: 100,
            created_at_ms: 100,
        };
        vault.commit_dm_read(id, Some(&pending)).unwrap();
        assert_eq!(
            vault.has_outbox_entry(&pending.entry_id).unwrap(),
            id == "shared"
        );
    }
    assert!(!vault.unread_dm_counts().unwrap().contains_key(peer));
    assert!(vault.dm_read_is_private("private").unwrap());
}

#[test]
fn honest_receipt_state_transitions_never_conflate_carrier_with_recipient() {
    let vault = VaultDb::open_in_memory(b"honest-receipts").expect("open");
    vault
        .put_message(&sample_message(
            "msg-r1",
            MessageScopeKind::Dm,
            "WBG0:bob",
            "hello bob",
        ))
        .expect("insert msg");

    assert!(!ReceiptState::QueuedLocal.is_recipient_confirmed());
    assert!(!ReceiptState::AcceptedByCarrier.is_recipient_confirmed());
    assert!(ReceiptState::DeliveredToRecipient.is_recipient_confirmed());
    assert!(ReceiptState::ReadByRecipient.is_recipient_confirmed());

    let after_carrier = vault.record_carrier_acceptance("msg-r1").unwrap();
    assert_eq!(after_carrier, ReceiptState::AcceptedByCarrier);
    assert!(!after_carrier.is_recipient_confirmed());

    assert!(matches!(
        vault
            .record_recipient_receipt("msg-r1", ReceiptState::AcceptedByCarrier)
            .unwrap_err(),
        VaultError::InvalidReceiptTransition { .. }
    ));

    assert_eq!(
        vault
            .record_recipient_receipt("msg-r1", ReceiptState::DeliveredToRecipient)
            .unwrap(),
        ReceiptState::DeliveredToRecipient
    );
    assert_eq!(
        vault.record_carrier_acceptance("msg-r1").unwrap(),
        ReceiptState::DeliveredToRecipient
    );
    assert!(matches!(
        vault
            .transition_message_receipt("msg-r1", ReceiptState::AcceptedByCarrier)
            .unwrap_err(),
        VaultError::InvalidReceiptTransition {
            current: ReceiptState::DeliveredToRecipient,
            attempted: ReceiptState::AcceptedByCarrier,
        }
    ));
    let mut pending_read = OutboxEntry {
        entry_id: "ack-3:msg-r1".into(),
        target_id: "WBG0:bob".into(),
        packet_bytes: vec![1],
        attempts: 0,
        next_retry_ms: u64::MAX,
        created_at_ms: 100,
    };
    assert!(vault.commit_dm_read("msg-r1", Some(&pending_read)).is_err());
    assert!(!vault.has_outbox_entry(&pending_read.entry_id).unwrap());
    assert_eq!(
        vault.get_message("msg-r1").unwrap().unwrap().receipt_state,
        ReceiptState::DeliveredToRecipient
    );
    pending_read.next_retry_ms = 100;
    vault.commit_dm_read("msg-r1", Some(&pending_read)).unwrap();
    assert_eq!(
        vault.get_message("msg-r1").unwrap().unwrap().receipt_state,
        ReceiptState::ReadByRecipient
    );
    let backed_off = vault
        .mark_outbox_attempt(&pending_read.entry_id, 1000)
        .unwrap()
        .unwrap();
    vault.commit_dm_read("msg-r1", Some(&pending_read)).unwrap();
    assert_eq!(
        vault.get_outbox_entry(&pending_read.entry_id).unwrap(),
        Some(backed_off)
    );
}

#[test]
fn dm_attachment_search_uses_current_contacts_and_excludes_other_messages() {
    use crate::vault::AttachmentInventoryFilter;

    let dir = TempDir::new().unwrap();
    let vault = VaultDb::open(dir.path(), b"attachment-search-fixture").unwrap();
    populate_canary_vault(&vault);
    let alice = "WBG0:acct_alice_self_certifying_id";
    let bob = "WBG0:bob_id";
    let carol = "WBG0:carol_id";
    let mut contact = vault.get_contact(bob).unwrap().unwrap();
    contact.contact_id = carol.to_owned();
    vault.upsert_contact(&contact).unwrap();
    for (id, kind, scope, sender) in [
        ("bob-file", MessageScopeKind::Dm, bob, alice),
        ("carol-file", MessageScopeKind::Dm, carol, carol),
        ("space-file", MessageScopeKind::Channel, bob, alice),
        ("other-author", MessageScopeKind::Dm, bob, carol),
        (
            "unknown-contact",
            MessageScopeKind::Dm,
            "WBG0:unknown",
            alice,
        ),
        ("deleted-file", MessageScopeKind::Dm, bob, alice),
    ] {
        let mut message = sample_message(id, kind, scope, "fixture");
        message.sender_id = sender.to_owned();
        if id == "carol-file" {
            // Saved later than Bob's file despite the sender's earlier timestamp.
            message.created_at_ms -= 1000;
        }
        message.attachments_json = serde_json::json!([{
            "filename": "coral-photo.png", "total_bytes": 10, "blob_cid": id
        }])
        .to_string();
        vault.put_message(&message).unwrap();
    }
    vault
        .apply_tombstone("deleted-file", alice, 1_700_000_099_000, |_, _| None)
        .unwrap();
    let search = |contact_id| {
        vault
            .list_attachment_inventory_rows(
                None,
                24,
                Some(AttachmentInventoryFilter::Dm {
                    contact_id,
                    account_id: alice,
                    query: Some("PHOTO"),
                }),
            )
            .unwrap()
            .into_iter()
            .map(|row| row.message_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(search(None), ["carol-file", "bob-file"]);
    assert_eq!(search(Some(bob)), ["bob-file"]);

    let estimate = |contact_id, limit| {
        let mut files = Vec::new();
        let truncated = vault.visit_dm_attachments(contact_id, limit, |raw| {
            let file: serde_json::Value = serde_json::from_str(raw).unwrap();
            files.push(file["blob_cid"].as_str().unwrap().to_owned());
            Ok(())
        })?;
        Ok::<_, VaultError>((files, truncated))
    };
    // The original canary message in Bob's history also has an attachment.
    let bob_files = estimate(Some(bob), 2).unwrap();
    assert_eq!(bob_files.0, ["bob-file", "aa"]);
    assert!(!bob_files.1);
    vault.set_dm_blocked(carol, true).unwrap();
    let (files, truncated) = estimate(None, 2).unwrap();
    assert_eq!(files, ["carol-file", "bob-file"]);
    assert!(truncated);
    vault.set_dm_removed(carol, true).unwrap();
    assert_eq!(estimate(None, 2).unwrap(), bob_files);
    for excluded in [carol, "WBG0:unknown"] {
        assert!(matches!(
            estimate(Some(excluded), 2),
            Err(VaultError::NotFound(_))
        ));
    }
    vault.set_dm_removed(carol, false).unwrap();
    vault.set_dm_blocked(carol, false).unwrap();
    vault.delete_contact(carol).unwrap();
    assert_eq!(search(None), ["bob-file"]);
    assert_eq!(estimate(None, 2).unwrap(), bob_files);
}

#[test]
fn reactions_and_tombstones_block_out_of_order_message_resurrection() {
    let dir = TempDir::new().expect("tempdir");
    let vault = VaultDb::open(dir.path(), b"tombstone-vault").expect("open");

    vault
        .put_message(&sample_message(
            "msg-del-1",
            MessageScopeKind::Channel,
            "chan-1",
            "SENSITIVE_BODY_TO_BE_REDACTED",
        ))
        .expect("insert msg-del-1");

    vault
        .set_reaction("msg-del-1", "WBG0:bob", "🔥", false)
        .unwrap();
    vault
        .set_reaction("msg-del-1", "WBG0:alice", "🔥", false)
        .unwrap();
    vault
        .set_reaction("msg-del-1", "WBG0:alice", "🔥", false)
        .unwrap();
    let counts = vault
        .set_reaction("msg-del-1", "WBG0:carol", "🛡️", false)
        .unwrap();
    let fire = counts.iter().find(|r| r.emoji == "🔥").unwrap();
    assert_eq!(fire.count, 2);
    assert_eq!(fire.sender_ids, vec!["WBG0:alice", "WBG0:bob"]);

    let after_remove = vault
        .set_reaction("msg-del-1", "WBG0:bob", "🔥", true)
        .unwrap();
    assert_eq!(
        after_remove.iter().find(|r| r.emoji == "🔥").unwrap().count,
        1
    );

    vault
        .apply_tombstone("msg-del-1", "WBG0:alice", 1_700_000_099_000, |_, _| None)
        .expect("apply tombstone");
    let redacted = vault.get_message("msg-del-1").unwrap().unwrap();
    assert!(redacted.deleted && redacted.body.is_empty());
    assert_eq!(redacted.attachments_json, "[]");
    assert!(redacted.embed_json.is_empty());
    assert!(vault.get_reaction_counts("msg-del-1").unwrap().is_empty());

    assert!(
        !vault
            .put_message(&sample_message(
                "msg-del-1",
                MessageScopeKind::Channel,
                "chan-1",
                "RESURRECTED_PLAINTEXT_ATTACK",
            ))
            .unwrap()
    );
    assert!(
        vault
            .get_message("msg-del-1")
            .unwrap()
            .unwrap()
            .body
            .is_empty()
    );
    assert!(matches!(
        vault
            .set_reaction("msg-del-1", "WBG0:bob", "👀", false)
            .unwrap_err(),
        VaultError::Tombstoned(_)
    ));

    // Tombstone arriving BEFORE message on out-of-order sync:
    vault
        .apply_tombstone(
            "msg-pre-tombstoned",
            "WBG0:alice",
            1_700_000_100_000,
            |_, _| None,
        )
        .unwrap();
    assert!(
        !vault
            .put_message(&sample_message(
                "msg-pre-tombstoned",
                MessageScopeKind::Channel,
                "chan-1",
                "LATE_ARRIVING_TOMBSTONED_CANARY_9999",
            ))
            .unwrap()
    );

    let raw_db = fs::read(dir.path().join(VAULT_DB_FILENAME)).unwrap();
    assert!(!contains_subslice(
        &raw_db,
        b"LATE_ARRIVING_TOMBSTONED_CANARY_9999"
    ));
    assert!(!contains_subslice(&raw_db, b"RESURRECTED_PLAINTEXT_ATTACK"));
}

#[test]
fn outbound_dm_rolls_back_before_retry_packet_can_be_stored() {
    let dir = TempDir::new().unwrap();
    let passphrase = b"outbound-dm-test";
    let vault = VaultDb::open(dir.path(), passphrase).unwrap();
    vault
        .put_local_account(&sample_account("alice", 1))
        .unwrap();
    let receipt_key = [13; 32];
    let operation = (&[15; 16], &[31; 32]);
    let mut session = DmSessionRecord {
        contact_id: "WBG0:peer".into(),
        ratchet_state_bytes: vec![1],
        updated_at_ms: 1,
    };
    vault.put_dm_session(&session).unwrap();
    let previous_session = session.clone();
    session.ratchet_state_bytes = vec![2];
    session.updated_at_ms = 2;

    let msg = sample_message(
        "dm-1",
        MessageScopeKind::Dm,
        &session.contact_id,
        "queued reply",
    );
    let mut outbox = OutboxEntry {
        entry_id: "dm:dm-1".into(),
        target_id: session.contact_id.clone(),
        packet_bytes: vec![42],
        attempts: 0,
        next_retry_ms: u64::MAX,
        created_at_ms: msg.created_at_ms,
    };
    assert!(
        vault
            .commit_outbound_dm_with_operation(
                &session,
                &msg,
                &outbox,
                &receipt_key,
                Some(operation)
            )
            .is_err()
    );
    assert_eq!(
        vault.get_dm_session(&session.contact_id).unwrap(),
        Some(previous_session)
    );
    assert!(vault.get_message(&msg.message_id).unwrap().is_none());
    assert!(vault.dm_receipt_key(&msg.message_id).unwrap().is_none());
    assert!(vault.list_outbox_entries().unwrap().is_empty());
    assert!(vault.get_dm_send_operation(operation.0).unwrap().is_none());

    outbox.next_retry_ms = msg.created_at_ms;
    vault
        .commit_outbound_dm_with_operation(&session, &msg, &outbox, &receipt_key, Some(operation))
        .unwrap();
    assert_eq!(
        vault.get_dm_session(&session.contact_id).unwrap().as_ref(),
        Some(&session)
    );
    assert_eq!(
        vault.get_message(&msg.message_id).unwrap().as_ref(),
        Some(&msg)
    );
    assert_eq!(
        vault.get_outbox_entry(&outbox.entry_id).unwrap().as_ref(),
        Some(&outbox)
    );
    let id = &msg.message_id;
    assert!(!vault.record_dm_storage_ack(id).unwrap());
    let first = [1; 32];
    let second = [2; 32];
    let stored =
        |v: &VaultDb, key, since| v.has_recent_dm_router_storage_ack(id, &key, since).unwrap();
    assert!(vault.record_dm_router_storage_ack(id, &first, 10).unwrap());
    assert!(!vault.record_dm_router_storage_ack(id, &first, 9).unwrap());
    assert!(!stored(&vault, second, 0));
    assert!(stored(&vault, first, 10));
    assert!(!stored(&vault, first, 11));
    vault.record_carrier_acceptance(id).unwrap();
    assert!(!vault.dm_storage_acknowledged(id).unwrap());
    assert!(vault.record_dm_storage_ack(id).unwrap());
    assert!(!vault.record_dm_storage_ack(id).unwrap());
    drop(vault);
    let vault = VaultDb::open_existing(dir.path(), passphrase).unwrap();
    assert!(vault.dm_storage_acknowledged(id).unwrap());
    assert!(stored(&vault, first, 10));
    for key in 2..=5 {
        assert!(
            vault
                .record_dm_router_storage_ack(id, &[key; 32], 20)
                .unwrap()
        );
    }
    assert!(!stored(&vault, first, 0));
    assert!(stored(&vault, second, 20));
    let mut replacement = outbox.clone();
    replacement.packet_bytes.push(1);
    vault.enqueue_outbox(&replacement).unwrap();
    assert!(!stored(&vault, second, 0));
    assert!(vault.record_dm_router_storage_ack(id, &first, 30).unwrap());
    assert_eq!(
        vault.get_message(id).unwrap().unwrap().receipt_state,
        ReceiptState::AcceptedByCarrier
    );
    // A journal deletion must also clear the marker, even if the ID is reused.
    assert!(vault.ack_outbox_entry(&outbox.entry_id).unwrap());
    assert!(!vault.record_dm_storage_ack(id).unwrap());
    vault.enqueue_outbox(&outbox).unwrap();
    assert!(!stored(&vault, first, 0));
    assert!(vault.record_dm_router_storage_ack(id, &first, 40).unwrap());
    assert!(!vault.dm_storage_acknowledged(id).unwrap());
    assert!(vault.record_dm_storage_ack(id).unwrap());
    // A late storage response must lose to delivery even before journal cleanup.
    vault
        .record_recipient_receipt(id, ReceiptState::DeliveredToRecipient)
        .unwrap();
    assert!(!vault.dm_storage_acknowledged(id).unwrap());
    assert!(!vault.record_dm_storage_ack(id).unwrap());
    assert!(!stored(&vault, first, 0));
    assert!(!vault.record_dm_router_storage_ack(id, &first, 50).unwrap());
    assert_eq!(
        vault.get_dm_send_operation(operation.0).unwrap(),
        Some((msg.message_id.clone(), Some(operation.1.to_vec())))
    );
    assert_eq!(
        vault.dm_receipt_key(&msg.message_id).unwrap().as_deref(),
        Some(&receipt_key)
    );
    let state = vault
        .commit_dm_receipt(&msg.message_id, ReceiptState::ReadByRecipient)
        .unwrap();
    assert_eq!(state, ReceiptState::ReadByRecipient);
    assert!(vault.get_outbox_entry(&outbox.entry_id).unwrap().is_none());
    assert!(!vault.dm_storage_acknowledged(id).unwrap());

    let msg = sample_message(
        "dm-2",
        MessageScopeKind::Dm,
        &session.contact_id,
        "cancelled reply",
    );
    outbox.entry_id = "dm:dm-2".into();
    vault
        .commit_outbound_dm(&session, &msg, &outbox, &receipt_key)
        .unwrap();
    assert!(
        vault
            .record_dm_router_storage_ack("dm-2", &first, 10)
            .unwrap()
    );
    assert!(vault.has_outbox_entry(&outbox.entry_id).unwrap());
    let queued = |id: &str| OutboxEntry {
        entry_id: id.to_owned(),
        ..outbox.clone()
    };
    let edits = [
        "dmedit:dm-2:101",
        "dmedit:dm-2:102",
        "react:dm-2:WBG0:peer:103",
    ];
    let untouched = [
        "dmedit:dm-20:101",
        "dmedit:dm-2:other:101",
        "del:dm-20:WBG0:peer",
        "react:dm-2:other:WBG0:peer:103",
    ];
    for id in edits.into_iter().chain(untouched) {
        vault.enqueue_outbox(&queued(id)).unwrap();
    }
    let mut removal = queued("del:dm-2:WBG0:peer");
    let retract = |entry: &OutboxEntry| {
        vault.apply_tombstone_with_retraction(
            &msg.message_id,
            &msg.sender_id,
            msg.created_at_ms,
            |_, _| None,
            Some(entry),
        )
    };
    removal.next_retry_ms = u64::MAX;
    assert!(retract(&removal).is_err());
    assert!(vault.get_tombstone(&msg.message_id).unwrap().is_none());
    assert_eq!(
        vault.get_message(&msg.message_id).unwrap().unwrap().body,
        msg.body
    );
    assert!(vault.has_outbox_entry(&outbox.entry_id).unwrap());
    assert!(vault.has_outbox_entry(edits[0]).unwrap());
    assert!(!vault.has_outbox_entry(&removal.entry_id).unwrap());
    removal.next_retry_ms = msg.created_at_ms;
    retract(&removal).unwrap();
    assert!(
        !vault
            .has_recent_dm_router_storage_ack("dm-2", &first, 0)
            .unwrap()
    );
    let cancelled = |frame, entry| {
        vault
            .dm_handoff_cancelled(frame, entry, &session.contact_id, msg.created_at_ms)
            .unwrap()
    };
    assert!(cancelled("dm-2", None));
    for id in edits {
        assert!(cancelled("separate-frame", Some(id)));
    }
    for id in untouched {
        assert!(!cancelled("separate-frame", Some(id)));
    }
    assert!(vault.wake_dm_outbox(&session.contact_id).unwrap());
    assert_eq!(
        vault
            .get_outbox_entry(&removal.entry_id)
            .unwrap()
            .unwrap()
            .next_retry_ms,
        0
    );
    assert_eq!(
        vault
            .get_outbox_entry(untouched[2])
            .unwrap()
            .unwrap()
            .next_retry_ms,
        outbox.next_retry_ms
    );
    assert!(!vault.has_outbox_entry(&outbox.entry_id).unwrap());
    assert!(vault.get_message(&msg.message_id).unwrap().unwrap().deleted);
    for id in edits {
        assert!(!vault.has_outbox_entry(id).unwrap());
        assert!(matches!(
            vault.enqueue_outbox(&queued(id)),
            Err(VaultError::Tombstoned(ref parent)) if parent == "dm-2"
        ));
    }
    for id in untouched {
        assert!(vault.has_outbox_entry(id).unwrap());
    }

    // Recreate a pre-fix journal containing an edit left behind by deletion.
    drop(vault);
    let vault = {
        let salt = fs::read(dir.path().join(VAULT_SALT_FILENAME)).unwrap();
        let key = derive_vault_key(passphrase, &salt.try_into().unwrap()).unwrap();
        let conn = rusqlite::Connection::open(dir.path().join(VAULT_DB_FILENAME)).unwrap();
        let raw_key = crate::kdf::format_sqlcipher_raw_key(&key);
        conn.pragma_update(None, "key", raw_key.as_str()).unwrap();
        conn.execute(
            "INSERT INTO outbox_journal (entry_id, target_id, packet_bytes, attempts, next_retry_ms, created_at_ms)
             VALUES (?1, ?2, ?3, 1, 0, 0)",
            rusqlite::params![edits[0], outbox.target_id, outbox.packet_bytes],
        )
        .unwrap();
        // Fail the final cleanup statement after both schema and data changes.
        // ABORT only cancels that statement. The opening transaction must undo the rest.
        conn.execute_batch(
            "DROP INDEX idx_outbox_due;
             INSERT INTO request_counts(received_at_s, accepted) VALUES (1, 1);
             CREATE TRIGGER fail_edit_cleanup BEFORE DELETE ON outbox_journal
             BEGIN SELECT RAISE(ABORT, 'fixture edit cleanup failed'); END;",
        )
        .unwrap();
        let upgrade_state = || -> (bool, bool, bool) {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'index' AND name = 'idx_outbox_due'),
                        EXISTS(SELECT 1 FROM request_counts WHERE received_at_s = 1),
                        EXISTS(SELECT 1 FROM outbox_journal WHERE entry_id = ?1)",
                [edits[0]],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap()
        };
        assert!(matches!(
            VaultDb::open_existing(dir.path(), passphrase),
            Err(VaultError::Sqlite(rusqlite::Error::SqliteFailure(_, Some(message))))
                if message == "fixture edit cleanup failed"
        ));
        assert_eq!(upgrade_state(), (false, true, true));
        conn.execute_batch("DROP TRIGGER fail_edit_cleanup;")
            .unwrap();
        let vault = VaultDb::open_existing(dir.path(), passphrase).unwrap();
        assert_eq!(upgrade_state(), (true, false, false));
        vault
    };
    assert!(!vault.has_outbox_entry(edits[0]).unwrap());
    for id in untouched {
        assert!(vault.has_outbox_entry(id).unwrap());
    }
}

#[test]
fn inbound_dm_edits_wait_for_the_right_original_and_respect_deletion() {
    let dir = TempDir::new().unwrap();
    let passphrase = b"early-edit-test";
    let vault = VaultDb::open(dir.path(), passphrase).unwrap();
    vault
        .put_local_account(&sample_account("local", 1))
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        * 1000;
    let contact = ContactRecord {
        contact_id: "WBG0:peer".into(),
        alias: "Peer".into(),
        descriptor_cbor: vec![1],
        safety_code: "12345".into(),
        verified: true,
        route_blob: vec![1],
        dht_record_cap_opt: None,
        updated_at_ms: now,
    };
    let session = DmSessionRecord {
        contact_id: contact.contact_id.clone(),
        ratchet_state_bytes: vec![1],
        updated_at_ms: now,
    };
    let edit = |db: &VaultDb, id: &str, text: &str, timestamp| {
        db.commit_inbound_dm_edit(&session, &contact, id, text, timestamp)
            .unwrap()
    };
    let deliver = |db: &VaultDb, id: &str, time| {
        let mut msg = sample_message(id, MessageScopeKind::Dm, &contact.contact_id, "original");
        msg.sender_id.clone_from(&contact.contact_id);
        msg.receipt_state = ReceiptState::DeliveredToRecipient;
        let mut received = session.clone();
        received.updated_at_ms = time;
        db.commit_inbound_dm(&received, &contact, Some((&msg, Some(&[19; 32]))))
            .unwrap();
        db.get_message(id).unwrap().unwrap()
    };
    assert!(!edit(&vault, "late", "second", 2));
    assert!(!edit(&vault, "late", "first", 1));
    assert!(!edit(&vault, "late", "latest", 3));
    assert!(vault.get_message("late").unwrap().is_none());
    assert!(vault.dm_receipt_key("late").unwrap().is_none());
    assert!(
        vault
            .has_pending_dm_edit(&contact.contact_id, "late", now)
            .unwrap()
    );
    assert!(
        !vault
            .has_pending_dm_edit("WBG0:other", "late", now)
            .unwrap()
    );
    assert!(
        !vault
            .has_pending_dm_edit(&contact.contact_id, "late", now + 7 * 86_400_000)
            .unwrap()
    );
    drop(vault);
    let vault = VaultDb::open_existing(dir.path(), passphrase).unwrap();
    let stored = deliver(&vault, "late", now);
    assert!(
        !vault
            .has_pending_dm_edit(&contact.contact_id, "late", now)
            .unwrap()
    );
    assert_eq!(stored.body, "latest");
    assert_eq!(stored.edited_at_ms, Some(3));
    assert!(!edit(&vault, "late", "duplicate", 3));
    assert!(edit(&vault, "late", "visible", 4));
    let mut other = contact.clone();
    other.contact_id = "WBG0:other".into();
    let mut stranger = session.clone();
    stranger.contact_id.clone_from(&other.contact_id);
    for id in ["late", "another"] {
        assert!(
            !vault
                .commit_inbound_dm_edit(&stranger, &other, id, "wrong sender", 9)
                .unwrap()
        );
    }
    assert_eq!(vault.get_message("late").unwrap().unwrap().body, "visible");
    assert_eq!(deliver(&vault, "another", now).body, "original");
    assert!(!edit(&vault, "deleted", "before deletion", 2));
    vault
        .apply_tombstone("deleted", &contact.contact_id, now, |_, _| None)
        .unwrap();
    assert!(!edit(&vault, "deleted", "after deletion", 3));
    let deleted = deliver(&vault, "deleted", now);
    assert!(deleted.deleted && deleted.body.is_empty());
    for n in 0..17 {
        assert!(!edit(&vault, &format!("bounded-{n}"), "queued", 2));
    }
    assert!(!edit(&vault, "bounded-0", "updated at capacity", 3));
    assert_eq!(
        deliver(&vault, "bounded-0", now).body,
        "updated at capacity"
    );
    assert_eq!(deliver(&vault, "bounded-16", now).body, "original");
    vault.set_dm_blocked(&contact.contact_id, true).unwrap();
    vault.set_dm_blocked(&contact.contact_id, false).unwrap();
    assert_eq!(deliver(&vault, "bounded-1", now).body, "original");
    assert!(!edit(&vault, "expired", "too late", 5));
    assert_eq!(
        deliver(&vault, "expired", now + 7 * 86_400_000).body,
        "original"
    );
}

#[test]
fn inbound_dm_does_not_consume_ratchet_if_message_storage_fails() {
    let vault = VaultDb::open_in_memory(b"inbound-dm-test").unwrap();
    let mut contact = ContactRecord {
        contact_id: "WBG0:peer".into(),
        alias: "Peer".into(),
        descriptor_cbor: vec![1],
        safety_code: "12345".into(),
        verified: true,
        route_blob: vec![1],
        dht_record_cap_opt: None,
        updated_at_ms: 1,
    };
    let mut session = DmSessionRecord {
        contact_id: contact.contact_id.clone(),
        ratchet_state_bytes: vec![1],
        updated_at_ms: 1,
    };
    vault.commit_inbound_dm(&session, &contact, None).unwrap();
    let previous_contact = contact.clone();
    let previous_session = session.clone();
    contact.route_blob = vec![2];
    contact.updated_at_ms = 2;
    session.ratchet_state_bytes = vec![2];
    session.updated_at_ms = 2;

    let mut msg = sample_message(
        "dm-2",
        MessageScopeKind::Dm,
        &session.contact_id,
        "incoming reply",
    );
    msg.sender_id = session.contact_id.clone();
    msg.receipt_state = ReceiptState::DeliveredToRecipient;
    let timestamp = msg.created_at_ms;
    let receipt_key = [31; 32];
    msg.created_at_ms = u64::MAX;
    assert!(
        vault
            .commit_inbound_dm(&session, &contact, Some((&msg, Some(&receipt_key))))
            .is_err()
    );
    assert_eq!(
        vault.get_contact(&contact.contact_id).unwrap(),
        Some(previous_contact)
    );
    assert_eq!(
        vault.get_dm_session(&session.contact_id).unwrap(),
        Some(previous_session)
    );
    assert!(vault.get_message(&msg.message_id).unwrap().is_none());
    assert!(vault.dm_receipt_key(&msg.message_id).unwrap().is_none());

    msg.created_at_ms = timestamp;
    vault
        .commit_inbound_dm(&session, &contact, Some((&msg, Some(&receipt_key))))
        .unwrap();
    assert_eq!(
        vault.get_contact(&contact.contact_id).unwrap().as_ref(),
        Some(&contact)
    );
    assert_eq!(
        vault.get_dm_session(&session.contact_id).unwrap().as_ref(),
        Some(&session)
    );
    assert_eq!(vault.get_message(&msg.message_id).unwrap(), Some(msg));
}

#[test]
fn outbox_journal_retry_backoff_and_ack_lifecycle() {
    let vault = VaultDb::open_in_memory(b"outbox-test").expect("open");
    vault
        .enqueue_outbox(&OutboxEntry {
            entry_id: "e-due".to_string(),
            target_id: "WBG0:bob".to_string(),
            packet_bytes: vec![0xAA; 1024],
            attempts: 0,
            next_retry_ms: 1_000,
            created_at_ms: 900,
        })
        .unwrap();
    vault
        .enqueue_outbox(&OutboxEntry {
            entry_id: "e-future".to_string(),
            target_id: "WBG0:carol".to_string(),
            packet_bytes: vec![0xBB; 1024],
            attempts: 0,
            next_retry_ms: 5_000,
            created_at_ms: 950,
        })
        .unwrap();

    let due_at_1500 = vault.due_outbox_entries(1_500).unwrap();
    assert_eq!(due_at_1500.len(), 1);
    assert_eq!(due_at_1500[0].entry_id, "e-due");

    let bumped = vault.mark_outbox_attempt("e-due", 6_000).unwrap().unwrap();
    assert_eq!(bumped.attempts, 1);
    assert_eq!(bumped.next_retry_ms, 6_000);

    let due_at_5000 = vault.due_outbox_entries(5_000).unwrap();
    assert_eq!(due_at_5000.len(), 1);
    assert_eq!(due_at_5000[0].entry_id, "e-future");

    assert!(vault.ack_outbox_entry("e-due").unwrap());
    assert!(!vault.ack_outbox_entry("e-due").unwrap());
    assert!(vault.get_outbox_entry("e-due").unwrap().is_none());
    assert_eq!(vault.list_outbox_entries().unwrap().len(), 1);
}

#[test]
fn outbox_block_holds_only_dm_delivery_until_unblocked() {
    let vault = VaultDb::open_in_memory(b"blocked-outbox").unwrap();
    populate_canary_vault(&vault);
    let mut dm = vault.get_outbox_entry("outbox-1").unwrap().unwrap();
    dm.next_retry_ms = 1;
    dm.entry_id = "dm:one".into();
    let deletion = OutboxEntry {
        entry_id: "del:old:WBG0:bob_id".into(),
        ..dm.clone()
    };
    let other = OutboxEntry {
        entry_id: "dm:two".into(),
        target_id: "WBG0:carol".into(),
        ..dm.clone()
    };
    let entries = [dm, deletion, other];
    for entry in &entries {
        vault.enqueue_outbox(entry).unwrap();
    }
    vault.set_dm_blocked("WBG0:bob_id", true).unwrap();
    assert_eq!(vault.due_outbox_entries(1).unwrap(), entries[1..]);
    vault.set_dm_blocked("WBG0:bob_id", false).unwrap();
    assert_eq!(vault.due_outbox_entries(1).unwrap(), entries);
}

#[test]
fn dht_records_cache_survives_restart_and_enforces_monotonic_seq() {
    let dir = TempDir::new().expect("tempdir");
    let rec_hex = "ab".repeat(32);
    let owner_pk = [0x42u8; 32];
    let schema_cbor = vec![0xa1, 0x66, b's', b'i', b'n', b'g', b'l', b'e', 0x04];

    {
        let vault = VaultDb::open(dir.path(), b"dht-cache-pass").expect("open");
        assert!(matches!(
            vault.put_dht_subkey(&rec_hex, 0, 1, &[0x01]).unwrap_err(),
            VaultError::NotFound(_)
        ));

        vault
            .put_dht_record(&rec_hex, &owner_pk, &schema_cbor)
            .unwrap();
        vault
            .put_dht_record(&rec_hex, &owner_pk, &schema_cbor)
            .unwrap();
        assert!(matches!(
            vault
                .put_dht_record(&rec_hex, &[0x99u8; 32], &schema_cbor)
                .unwrap_err(),
            VaultError::DhtRecordConflict(_)
        ));

        vault
            .put_dht_subkey(&rec_hex, 0, 5, b"signed-subkey-seq-5")
            .unwrap();
        assert!(matches!(
            vault
                .put_dht_subkey(&rec_hex, 0, 5, b"replay-seq-5")
                .unwrap_err(),
            VaultError::StaleDhtSubkey {
                existing_seq: 5,
                attempted_seq: 5
            }
        ));
        assert!(matches!(
            vault
                .put_dht_subkey(&rec_hex, 0, 4, b"rollback-seq-4")
                .unwrap_err(),
            VaultError::StaleDhtSubkey {
                existing_seq: 5,
                attempted_seq: 4
            }
        ));
        vault
            .put_dht_subkey(&rec_hex, 0, 6, b"signed-subkey-seq-6")
            .unwrap();
    }

    let reopened = VaultDb::open_existing(dir.path(), b"dht-cache-pass").unwrap();
    assert_eq!(
        reopened.get_dht_record(&rec_hex).unwrap().unwrap().owner_pk,
        owner_pk
    );
    let sub = reopened.get_dht_subkey(&rec_hex, 0).unwrap().unwrap();
    assert_eq!(sub.seq, 6);
    assert_eq!(sub.signed_subkey_cbor, b"signed-subkey-seq-6");
}

#[test]
fn reclaiming_attachments_preserves_other_blobs_and_current_drafts() {
    let dir = TempDir::new().unwrap();
    let active = [2; 16];
    let old = [1; 16];
    let cid = |data: &[u8]| *blake3::hash(data).as_bytes();
    let store = BlockStore::open_default(dir.path()).unwrap();
    for (payload, session) in [
        (b"active".as_slice(), Some(&active)),
        (b"abandoned".as_slice(), Some(&old)),
        (b"referenced".as_slice(), None),
        (b"history".as_slice(), None),
    ] {
        store
            .put_attachment_blob(&cid(payload), &[payload], session)
            .unwrap();
    }
    store.put_chunk(&cid(b"abandoned"), 1, b"damaged").unwrap();
    store
        .put_verified_blob(&cid(b"history"), &[b"history"])
        .unwrap();
    store
        .put_verified_blob(&cid(b"legacy"), &[b"legacy"])
        .unwrap();
    store
        .put_attachment_blob(&cid(b"legacy"), &[b"legacy"], None)
        .unwrap();
    store.put_opaque_replica(&[42; 32], &[b"relay"]).unwrap();
    let timed_relay = cid(b"timed relay");
    store
        .put_opaque_replica_with_deadline(&timed_relay, &[b"timed relay"], Some(500))
        .unwrap();
    let unknown = [43; 32];
    store.put_chunk(&unknown, 0, b"unknown block").unwrap();
    assert!(
        store
            .local_attachment_copy(&timed_relay, 11)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        store.delete_attachment_copy(&timed_relay),
        Err(VaultError::ChunkConflict)
    ));
    assert!(store.local_attachment_copy(&unknown, 13).unwrap().is_none());
    assert!(matches!(
        store.delete_attachment_copy(&unknown),
        Err(VaultError::BlobCidMismatch)
    ));
    let before = store.used_bytes().unwrap();
    drop(store);

    let store = BlockStore::open_default(dir.path()).unwrap();
    let live = [cid(b"referenced")].into_iter().collect();
    let copy = store
        .local_attachment_copy(&cid(b"abandoned"), 9)
        .unwrap()
        .unwrap();
    assert!(copy.damaged);
    assert_eq!(copy.stored_bytes, 16);
    let expected = [(cid(b"abandoned"), copy.stored_bytes)];
    let removed = store
        .reclaim_attachment_batch(&live, &active, 128, |batch| {
            assert_eq!(batch, expected);
            true
        })
        .unwrap();
    assert_eq!(removed, expected);
    assert_eq!(store.used_bytes().unwrap(), before - copy.stored_bytes);
    assert!(store.get_chunk(&[42; 32], 0).unwrap().is_some());
    assert_eq!(
        store
            .opaque_replica_chunk(&timed_relay, 0)
            .unwrap()
            .unwrap()
            .1,
        Some(500)
    );
}

#[test]
fn offline_attachment_repair_checks_digest_and_growth_before_replacing_blocks() {
    let chunks = [b"first".as_slice(), b"second".as_slice()];
    let damaged = b"xxxxx";
    let cid = *blake3::hash(b"firstsecond").as_bytes();
    let store = BlockStore::open_in_memory(11, 64).unwrap();
    store.put_chunk(&cid, 0, damaged).unwrap();
    store.put_chunk(&cid, 1, chunks[1]).unwrap();
    assert!(matches!(
        store.save_offline_attachment(&cid, &[damaged.as_slice(), chunks[1]]),
        Err(VaultError::BlobCidMismatch)
    ));
    assert_eq!(
        store.get_chunk(&cid, 0).unwrap().as_deref(),
        Some(damaged.as_slice())
    );
    store.save_offline_attachment(&cid, &chunks).unwrap();
    assert_eq!(store.used_bytes().unwrap(), 11);
    assert_eq!(
        store.get_chunk(&cid, 0).unwrap().as_deref(),
        Some(chunks[0])
    );
    assert_eq!(
        store.get_chunk(&cid, 1).unwrap().as_deref(),
        Some(chunks[1])
    );

    let full = BlockStore::open_in_memory(10, 64).unwrap();
    full.put_chunk(&cid, 0, damaged).unwrap();
    full.put_chunk(&[5; 32], 0, b"other").unwrap();
    assert!(matches!(
        full.save_offline_attachment(&cid, &chunks),
        Err(VaultError::QuotaExceeded)
    ));
    assert_eq!(full.used_bytes().unwrap(), 10);
    assert_eq!(
        full.get_chunk(&cid, 0).unwrap().as_deref(),
        Some(damaged.as_slice())
    );
    assert!(full.get_chunk(&cid, 1).unwrap().is_none());
}

#[test]
fn offline_attachment_reservation_covers_growth_and_preserves_quota_after_changes() {
    let chunks = [b"first".as_slice(), b"second".as_slice()];
    let cid = *blake3::hash(b"firstsecond").as_bytes();
    let store = BlockStore::open_in_memory(11, 64).unwrap();
    store.put_chunk(&cid, 0, b"xxxxx").unwrap();

    let held = store.reserve_offline_attachment(cid, 11).unwrap();
    assert_eq!(store.usage_with_reservations().unwrap(), (5, 6));
    assert!(matches!(
        store.put_chunk(&[1; 32], 0, b"x"),
        Err(VaultError::QuotaExceeded)
    ));
    // If the old bytes are removed during a fetch, another write can use
    // those bytes. The save must respect the current net growth at commit.
    store.delete_blob(&cid).unwrap();
    store.put_chunk(&[1; 32], 0, b"other").unwrap();
    assert!(matches!(
        store.save_reserved_offline_attachment(&chunks, held),
        Err(VaultError::QuotaExceeded)
    ));
    assert_eq!(store.usage_with_reservations().unwrap(), (5, 0));
    assert!(store.get_chunk(&cid, 0).unwrap().is_none());
    assert_eq!(store.get_chunk(&[1; 32], 0).unwrap().unwrap(), b"other");

    store.delete_blob(&[1; 32]).unwrap();
    let held = store.reserve_offline_attachment(cid, 11).unwrap();
    store
        .save_reserved_offline_attachment(&chunks, held)
        .unwrap();
    assert_eq!(store.usage_with_reservations().unwrap(), (11, 0));
    let already_present = store.reserve_offline_attachment(cid, 11).unwrap();
    assert_eq!(store.usage_with_reservations().unwrap(), (11, 0));
    store
        .save_reserved_offline_attachment(&chunks, already_present)
        .unwrap();
}

#[test]
fn live_block_quota_preserves_stored_bytes_and_transfer_reservations() {
    let store = BlockStore::open_in_memory(12, 64).unwrap();
    let saved = [1; 32];
    store.put_chunk(&saved, 0, b"first").unwrap();
    let pending = *blake3::hash(b"second").as_bytes();
    let held = store.reserve_offline_attachment(pending, 6).unwrap();

    assert!(matches!(
        store.set_max_total_bytes(10),
        Err(VaultError::QuotaInUse)
    ));
    let mut commits = 0;
    assert!(matches!(
        store.set_max_total_bytes_with_commit(10, || {
            commits += 1;
            Ok(())
        }),
        Err(VaultError::QuotaInUse)
    ));
    assert_eq!(commits, 0);
    assert!(matches!(
        store.set_max_total_bytes_with_commit(11, || Err(std::io::ErrorKind::PermissionDenied.into())),
        Err(VaultError::Io(err)) if err.kind() == std::io::ErrorKind::PermissionDenied
    ));
    assert_eq!(store.quota_usage().unwrap(), (12, 5, 6));
    store
        .set_max_total_bytes_with_commit(11, || {
            commits += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(commits, 1);
    assert_eq!(store.quota_usage().unwrap(), (11, 5, 6));
    assert!(matches!(
        store.put_chunk(&[2; 32], 0, b"x"),
        Err(VaultError::QuotaExceeded)
    ));
    store
        .save_reserved_offline_attachment(&[b"second"], held)
        .unwrap();

    store.set_max_total_bytes(5).unwrap();
    assert_eq!(store.quota_usage().unwrap(), (5, 11, 0));
    assert_eq!(store.get_chunk(&saved, 0).unwrap().unwrap(), b"first");
    assert_eq!(store.get_chunk(&pending, 0).unwrap().unwrap(), b"second");
    assert!(matches!(
        store.reserve_attachment_bytes(1),
        Err(VaultError::QuotaExceeded)
    ));
    store.set_max_total_bytes(12).unwrap();
    assert_eq!(store.quota_usage().unwrap(), (12, 11, 0));
    store.put_chunk(&[2; 32], 0, b"x").unwrap();

    // A pending replica must still leave the operator's three bytes free.
    store.set_max_total_bytes(22).unwrap();
    let replica = store.reserve_replica_bytes(6, 3).unwrap();
    assert!(matches!(
        store.set_max_total_bytes_with_reserve(20, 3),
        Err(VaultError::QuotaInUse)
    ));
    assert_eq!(store.quota_usage().unwrap(), (22, 12, 6));
    store.set_max_total_bytes_with_reserve(21, 3).unwrap();
    store
        .put_reserved_opaque_replica(&[3; 32], &[b"opaque"], None, replica)
        .unwrap();
    assert_eq!(store.quota_usage().unwrap(), (21, 18, 0));
    assert!(matches!(
        store.set_max_total_bytes_with_reserve(2, 3),
        Err(VaultError::InvalidInput(_))
    ));
    store.set_max_total_bytes_with_reserve(5, 3).unwrap();
    assert_eq!(store.quota_usage().unwrap(), (5, 18, 0));
}

#[test]
fn reserved_attachment_requires_matching_store_and_size() {
    let bytes = b"test ciphertext";
    let size = bytes.len() as u64;
    let cid = blake3::hash(bytes);
    let store = BlockStore::open_in_memory(size, 64).unwrap();
    let other = BlockStore::open_in_memory(size, 64).unwrap();
    let mismatch = store.reserve_attachment_bytes(size - 1).unwrap();
    assert!(matches!(
        store.put_reserved_attachment_blob(cid.as_bytes(), &[bytes], None, mismatch),
        Err(VaultError::InvalidInput(_))
    ));
    assert_eq!(store.usage_with_reservations().unwrap(), (0, 0));
    let borrowed = other.reserve_attachment_bytes(size).unwrap();
    assert!(matches!(
        store.put_reserved_attachment_blob(cid.as_bytes(), &[bytes], None, borrowed),
        Err(VaultError::InvalidInput(_))
    ));
    assert_eq!(other.usage_with_reservations().unwrap(), (0, 0));

    let reserved = store.reserve_attachment_bytes(size).unwrap();
    assert!(matches!(
        store.reserve_replica_bytes(1, 0),
        Err(VaultError::QuotaExceeded)
    ));
    store
        .put_reserved_attachment_blob(cid.as_bytes(), &[bytes], None, reserved)
        .unwrap();
    assert_eq!(store.usage_with_reservations().unwrap(), (size, 0));
    assert!(
        store
            .local_attachment_copy(cid.as_bytes(), size)
            .unwrap()
            .is_some()
    );
}

#[test]
fn isolated_blockstore_enforces_chunk_size_total_quota_and_cid_integrity() {
    let dir = TempDir::new().expect("blockstore tempdir");
    let default_store = BlockStore::open_default(dir.path().join("default").as_path()).unwrap();
    assert_eq!(
        default_store.max_total_bytes(),
        DEFAULT_BLOCKSTORE_QUOTA_BYTES
    );
    assert_eq!(default_store.max_chunk_bytes(), DEFAULT_MAX_CHUNK_BYTES);
    assert!(matches!(
        default_store
            .put_chunk(&[0xAAu8; 32], 0, &vec![0x55u8; DEFAULT_MAX_CHUNK_BYTES + 1])
            .unwrap_err(),
        VaultError::ChunkTooLarge
    ));

    let bounded_dir = dir.path().join("bounded");
    let store = BlockStore::open(&bounded_dir, 1_000, 600).unwrap();
    let cid_a = [0x01u8; 32];
    let cid_b = [0x02u8; 32];

    assert!(matches!(
        store.put_chunk(&cid_a, 0, &[0u8; 601]).unwrap_err(),
        VaultError::ChunkTooLarge
    ));
    assert!(matches!(
        store.put_chunk(&cid_a, 0, &[]).unwrap_err(),
        VaultError::InvalidInput(_)
    ));

    store.put_chunk(&cid_a, 0, &[0x11u8; 600]).unwrap();
    store.put_chunk(&cid_a, 1, &[0x22u8; 400]).unwrap();
    assert_eq!(store.used_bytes().unwrap(), 1_000);
    assert_eq!(store.chunk_count().unwrap(), 2);

    assert!(matches!(
        store.put_chunk(&cid_b, 0, &[0x33u8; 1]).unwrap_err(),
        VaultError::QuotaExceeded
    ));
    store.put_chunk(&cid_a, 0, &[0x11u8; 600]).unwrap();
    assert_eq!(store.used_bytes().unwrap(), 1_000);
    assert!(matches!(
        store.put_chunk(&cid_a, 0, &[0x99u8; 600]).unwrap_err(),
        VaultError::ChunkConflict
    ));

    assert!(matches!(
        store.delete_verified_blob(&cid_a),
        Err(VaultError::BlobCidMismatch)
    ));
    assert_eq!(store.used_bytes().unwrap(), 1_000);
    assert_eq!(store.delete_blob(&cid_a).unwrap(), 2);
    assert_eq!(store.used_bytes().unwrap(), 0);

    let chunk0 = vec![0xABu8; 500];
    let chunk1 = vec![0xCDu8; 450];
    let mut hasher = blake3::Hasher::new();
    hasher.update(&chunk0);
    hasher.update(&chunk1);
    let real_cid: [u8; 32] = *hasher.finalize().as_bytes();

    assert!(matches!(
        store
            .put_verified_blob(&[0xFFu8; 32], &[&chunk0, &chunk1])
            .unwrap_err(),
        VaultError::BlobCidMismatch
    ));
    let chunk2_over = vec![0xEFu8; 100];
    let mut over_hasher = blake3::Hasher::new();
    over_hasher.update(&chunk0);
    over_hasher.update(&chunk1);
    over_hasher.update(&chunk2_over);
    let over_cid: [u8; 32] = *over_hasher.finalize().as_bytes();
    assert!(matches!(
        store
            .put_verified_blob(&over_cid, &[&chunk0, &chunk1, &chunk2_over])
            .unwrap_err(),
        VaultError::QuotaExceeded
    ));
    assert_eq!(store.used_bytes().unwrap(), 0);

    store
        .put_verified_blob(&real_cid, &[&chunk0, &chunk1])
        .unwrap();
    assert_eq!(store.used_bytes().unwrap(), 950);
    drop(store);

    let reopened = BlockStore::open(&bounded_dir, 1_000, 600).unwrap();
    assert!(reopened.has_chunk(&real_cid, 0).unwrap());
    assert_eq!(reopened.get_chunk(&real_cid, 1).unwrap().unwrap(), chunk1);
    assert_eq!(reopened.get_blob_chunks(&real_cid).unwrap().len(), 2);
}

#[test]
fn channel_export_requires_local_origin_through_edits_and_removal() {
    let vault = VaultDb::open_in_memory(b"local-channel").unwrap();
    populate_canary_vault(&vault);
    let post = |id, text| sample_message(id, MessageScopeKind::Channel, "chan-ops", text);
    let export = || {
        let mut posts = Vec::new();
        let skipped = vault
            .visit_local_channel_posts("space-alpha", |created, edited, body| {
                posts.push((created, edited, body.to_owned()));
                Ok(())
            })
            .unwrap();
        (posts, skipped)
    };

    // A synchronized post can name this account. Neither a duplicate
    // local insert nor a later local edit may certify its origin.
    let legacy = post("legacy", "unconfirmed");
    let author = &legacy.sender_id;
    let time = legacy.created_at_ms;
    let verified = |id: &str, text: &str, offset: u64, local: bool| {
        vault.apply_verified_channel_edit(
            id,
            "chan-ops",
            author,
            text,
            time + offset,
            text.as_bytes(),
            local,
        )
    };
    let proof = |id: &str| vault.channel_edit_proof(id).unwrap();
    let original = |id: &str| vault.channel_post_proof(id).unwrap();
    let save = |rec: &MessageRecord| vault.save_channel_post_proof(rec, b"original").unwrap();
    assert!(!save(&legacy));
    vault.put_message(&legacy).unwrap();
    assert!(vault.put_local_channel_message(&legacy).is_err());
    assert!(!save(&post("legacy", "substitute")));
    let mut mismatched = legacy.clone();
    mismatched.sender_id = "WBG0:bob_id".into();
    assert!(!save(&mismatched));
    assert!(vault.save_channel_post_proof(&legacy, &[]).is_err());
    assert!(
        vault
            .save_channel_post_proof(&legacy, &[0; 16_385])
            .is_err()
    );
    assert!(save(&legacy));
    assert!(
        !vault
            .save_channel_post_proof(&legacy, b"replacement")
            .unwrap()
    );
    assert_eq!(original("legacy").as_deref(), Some(b"original".as_slice()));
    vault
        .edit_local_channel_message("legacy", author, "updated", time + 2)
        .unwrap();
    assert!(original("legacy").is_none());
    assert!(!save(&post("legacy", "updated")));
    // An unsigned snapshot's timestamp is not authoritative. Once a
    // verified correction is saved it cannot be replaced by a stale edit.
    assert!(verified("legacy", "correction", 1, false).unwrap());
    assert!(!verified("legacy", "older", 0, false).unwrap());
    assert!(!verified("legacy", "different", 1, false).unwrap());
    assert!(
        vault
            .apply_verified_channel_edit(
                "legacy",
                "another-channel",
                author,
                "misdirected",
                time + 9,
                b"proof",
                false
            )
            .is_err()
    );
    assert_eq!(proof("legacy").as_deref(), Some(b"correction".as_slice()));
    let mut other = post("other", "someone else");
    other.sender_id = "WBG0:bob_id".into();
    assert!(vault.put_local_channel_message(&other).is_err());
    assert!(vault.get_message("other").unwrap().is_none());
    let dm = sample_message("dm", MessageScopeKind::Dm, "chan-ops", "private");
    assert!(vault.put_local_channel_message(&dm).is_err());
    vault.put_message(&dm).unwrap();
    assert!(!save(&dm));
    assert!(!save(&post("dm", "private")));
    assert!(verified("dm", "forbidden", 1, false).is_err());
    assert!(proof("dm").is_none());
    vault.put_message(&other).unwrap();
    assert!(save(&other));
    vault
        .apply_tombstone("other", &other.sender_id, time + 1, |_, _| None)
        .unwrap();
    assert!(!vault.put_message(&other).unwrap());
    assert!(original("other").is_none() && !save(&other));
    vault.put_local_channel_message(&post("empty", "")).unwrap();
    assert!(save(&post("empty", "")));
    assert_eq!(export(), (vec![], 1));

    let mut later = post("a", "later");
    later.created_at_ms += 1;
    vault.put_local_channel_message(&later).unwrap();
    assert!(save(&later));
    vault
        .put_local_channel_message(&post("b", "earlier"))
        .unwrap();
    vault.record_carrier_acceptance("a").unwrap();
    assert!(original("a").is_some());
    vault
        .edit_local_channel_message("b", author, "local", time + 3)
        .unwrap();
    // First proof for the identical local edit keeps its export marker.
    assert!(!verified("b", "wrong", 3, false).unwrap());
    assert!(verified("b", "local", 3, false).unwrap());
    assert!(!verified("b", "local", 3, false).unwrap());
    assert!(
        vault
            .apply_verified_channel_edit(
                "b",
                "chan-ops",
                author,
                "too large",
                time + 4,
                &[0; 16_385],
                true
            )
            .is_err()
    );
    assert_eq!(proof("b").as_deref(), Some(b"local".as_slice()));
    assert_eq!(
        export(),
        (
            vec![
                (time, Some(time + 3), "local".to_owned()),
                (time + 1, None, "later".to_owned())
            ],
            1
        )
    );
    let stopped = vault.visit_local_channel_posts("space-alpha", |_, _, body| {
        assert_eq!(body, "local");
        Err(VaultError::InvalidInput("export limit".into()))
    });
    assert!(matches!(stopped, Err(VaultError::InvalidInput(_))));
    vault.edit_message("b", author, "remote", time + 4).unwrap();
    assert!(proof("b").is_none());
    assert!(verified("b", "same time correction", 4, false).unwrap());
    // A metadata-only substitution must not inherit the same ID's proof,
    // even after restoring the original metadata.
    let mut replaced = later.clone();
    replaced.attachments_json = "[]".into();
    vault.put_message(&replaced).unwrap();
    assert!(!save(&later));
    vault.put_message(&later).unwrap();
    assert!(original("a").is_none());
    later.body = "overwritten".into();
    vault.put_message(&later).unwrap();
    assert_eq!(export(), (vec![], 3));

    vault
        .put_local_channel_message(&post("gone", "remove"))
        .unwrap();
    assert!(verified("gone", "still mine", 1, true).unwrap());
    assert_eq!(export().0.len(), 1);
    vault
        .apply_tombstone("gone", author, time + 5, |_, _| None)
        .unwrap();
    assert!(proof("gone").is_none());
    assert!(
        !vault
            .save_channel_edit_proof("gone", "chan-ops", author, "still mine", time + 1, b"late")
            .unwrap()
    );
    vault
        .apply_tombstone("before", author, time + 6, |_, _| None)
        .unwrap();
    assert!(
        vault
            .put_local_channel_message(&post("before", "late"))
            .is_err()
    );
    assert!(vault.get_message("before").unwrap().is_none());
    assert_eq!(export(), (vec![], 3));
    vault
        .put_local_channel_message(&post("active", "mine"))
        .unwrap();
    assert!(verified("active", "imported", 1, false).unwrap());
    assert_eq!(export(), (vec![], 4));
    let mut snapshot = post("snapshot", "received");
    snapshot.edited_at_ms = Some(time + 3);
    vault.put_message(&snapshot).unwrap();
    let attach = |text| {
        vault
            .save_channel_edit_proof(
                "snapshot",
                "chan-ops",
                author,
                text,
                time + 3,
                b"snapshot proof",
            )
            .unwrap()
    };
    assert!(!attach("different"));
    assert!(attach("received"));
    vault
        .record_space_revocation("space-alpha", 1, |_, _| None)
        .unwrap();
    assert_eq!(export(), (vec![], 0));
    assert!(proof("active").is_none() && proof("snapshot").is_none());
    assert!(original("empty").is_none());
}

#[test]
fn message_edit_checks_author_and_refuses_tombstoned_messages() {
    let src_dir = TempDir::new().unwrap();
    let vault = VaultDb::create_new(src_dir.path(), b"edit-vault-pass").unwrap();
    vault
        .put_local_account(&sample_account("alice", 10))
        .unwrap();

    let msg = sample_message(
        "msg-edit-1",
        MessageScopeKind::Dm,
        "WBG0:bob",
        "original body",
    );
    vault.put_message(&msg).unwrap();

    // Missing message returns Ok(false)
    assert!(
        !vault
            .edit_message(
                "msg-unknown",
                "WBG0:acct_alice_self_certifying_id",
                "x",
                1_700_000_020_000
            )
            .unwrap()
    );

    // Non-author edit is refused
    assert!(matches!(
        vault
            .edit_message("msg-edit-1", "WBG0:mallory", "spoofed", 1_700_000_020_000)
            .unwrap_err(),
        VaultError::InvalidInput(_)
    ));

    // Author edit succeeds
    assert!(
        vault
            .edit_message(
                "msg-edit-1",
                "WBG0:acct_alice_self_certifying_id",
                "edited body v1",
                1_700_000_020_000,
            )
            .unwrap()
    );
    let updated = vault.get_message("msg-edit-1").unwrap().unwrap();
    assert_eq!(updated.body, "edited body v1");
    assert_eq!(updated.edited_at_ms, Some(1_700_000_020_000));

    // Stale/equal edit timestamp is ignored cleanly
    assert!(
        !vault
            .edit_message(
                "msg-edit-1",
                "WBG0:acct_alice_self_certifying_id",
                "stale edit",
                1_700_000_019_000,
            )
            .unwrap()
    );
    // Out-of-order replay of original unedited message does not clobber newer edit
    vault.put_message(&msg).unwrap();
    assert_eq!(
        vault.get_message("msg-edit-1").unwrap().unwrap().body,
        "edited body v1"
    );

    // Tombstone clears body & edited_at_ms and blocks further edits
    vault
        .apply_tombstone(
            "msg-edit-1",
            "WBG0:acct_alice_self_certifying_id",
            1_700_000_030_000,
            |_, _| None,
        )
        .unwrap();
    let redacted = vault.get_message("msg-edit-1").unwrap().unwrap();
    assert!(redacted.deleted);
    assert!(redacted.body.is_empty());
    assert_eq!(redacted.edited_at_ms, None);
    assert!(matches!(
        vault
            .edit_message(
                "msg-edit-1",
                "WBG0:acct_alice_self_certifying_id",
                "post-delete edit",
                1_700_000_040_000,
            )
            .unwrap_err(),
        VaultError::Tombstoned(_)
    ));
}

#[test]
fn relay_dht_store_persists_ciphertexts_without_plaintext_canaries() {
    use ed25519_dalek::SigningKey;
    use wbg_dht::{DhtEngine, HANDLE_DIRECTORY_SUBKEY, derive_handle_lookup_capability};

    let dir = TempDir::new().unwrap();
    let relay_dht_dir = dir.path().join("relay-dht");
    let alice_sk = SigningKey::from_bytes(&[0x5Au8; 32]);
    let mallory_sk = SigningKey::from_bytes(&[0x6Bu8; 32]);
    let canary_handle = "alice@thedead.dog";
    let canary_card = b"CANARY_SECRET_HANDLE_DIRECTORY_CARD_PAYLOAD_9876";

    let cap = derive_handle_lookup_capability(canary_handle).unwrap();
    let schema_cbor = cap.schema.to_canonical_cbor().unwrap();
    let entry = cap
        .seal_subkey(HANDLE_DIRECTORY_SUBKEY, 1, &alice_sk, canary_card)
        .unwrap();
    let entry_cbor = entry.to_cbor_bytes().unwrap();

    {
        let store = RelayDhtStore::open(&relay_dht_dir).unwrap();
        store
            .put_record(cap.record_id.as_bytes(), &cap.owner_pk, &schema_cbor)
            .unwrap();
        store
            .put_subkey(
                cap.record_id.as_bytes(),
                entry.subkey,
                entry.seq,
                &entry_cbor,
            )
            .unwrap();
        assert_eq!(store.record_count().unwrap(), 1);
        assert_eq!(store.subkey_count().unwrap(), 1);
    }

    let db_bytes = fs::read(relay_dht_dir.join(RELAY_DHT_DB_FILENAME)).unwrap();
    assert!(!contains_subslice(&db_bytes, canary_card));
    assert!(!contains_subslice(&db_bytes, canary_handle.as_bytes()));

    let restarted_engine = DhtEngine::new();
    let reopened = RelayDhtStore::open(&relay_dht_dir).unwrap();
    assert_eq!(reopened.load_into_engine(&restarted_engine).unwrap(), 1);

    let fetched = restarted_engine
        .get_subkey(cap.record_id, HANDLE_DIRECTORY_SUBKEY)
        .unwrap();
    assert_eq!(cap.open_subkey(&fetched).unwrap(), canary_card);

    // FirstClaimant pinning survives relay restart!
    let hijack = cap
        .seal_subkey(HANDLE_DIRECTORY_SUBKEY, 99, &mallory_sk, b"hijack")
        .unwrap();
    assert!(matches!(
        restarted_engine.put_subkey(hijack),
        Err(wbg_dht::DhtError::UnauthorizedWriter { subkey: 0 })
    ));
}
