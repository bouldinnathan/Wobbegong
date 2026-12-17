use super::super::super::contact;
use super::*;
use std::os::unix::fs::FileExt;

fn prefix() -> Vec<OsString> {
    [
        "--contact-prompt-config",
        "/synthetic/contact-config",
        "--authorize-contact-prompt-sha256",
        DIGEST,
    ]
    .map(OsString::from)
    .into()
}
fn contact_argv() -> Vec<OsString> {
    prefix().into_iter().chain(argv()).collect()
}
fn document() -> &'static str {
    "wobbegong.native-profile-contact-prompt.v1\nprompt=/synthetic/contact-prompt\n"
}

#[test]
fn contact_prefix_requires_all_original_authority_fields_in_exact_order() {
    let values = contact_argv();
    let parsed = contact::arguments(values.clone()).unwrap();
    let authorization = parsed.authentication.unwrap();
    let contact = authorization.contact_prompt.unwrap();
    assert_eq!(
        contact.configuration,
        Path::new("/synthetic/contact-config")
    );
    assert_eq!(contact.digest, config::hex32(DIGEST).unwrap());
    for count in 0..values.len() {
        assert!(contact::arguments(values.iter().take(count).cloned()).is_err());
    }
    for index in 0..values.len() {
        for replacement in [
            OsString::from("unrecognized"),
            OsString::from_vec(vec![0xff]),
        ] {
            let mut invalid = values.clone();
            invalid[index] = replacement;
            assert!(contact::arguments(invalid).is_err());
        }
    }
    let mut extra = values.clone();
    extra.push("--trust-configured-wayland-desktop".into());
    assert!(contact::arguments(extra).is_err());
    let mut reordered = values.clone();
    reordered.swap(0, 2);
    assert!(contact::arguments(reordered).is_err());
    assert!(contact::arguments(prefix().into_iter().chain(values)).is_err());
}

#[test]
fn contact_digest_cannot_replace_account_or_client_authorizations() {
    let mut values = contact_argv();
    let indices = [3, 9, 11, 13, 15, 17, 19];
    for (n, index) in indices.into_iter().enumerate() {
        values[index] = format!("{:064x}", n + 1).into();
    }
    let args = contact::arguments(values.clone()).unwrap();
    let auth = args.authentication.unwrap();
    for (actual, n) in [
        (auth.contact_prompt.unwrap().digest, 1),
        (args.authorized_digest, 2),
        (auth.prompt, 3),
        (auth.worker, 4),
        (auth.exec, 5),
        (auth.policy.0, 6),
        (auth.policy.1, 7),
    ] {
        assert_eq!(actual, config::hex32(&format!("{n:064x}")).unwrap());
    }
    for digest in [
        "0".repeat(64),
        "1".repeat(63),
        "1".repeat(65),
        DIGEST.to_uppercase(),
        "g".repeat(64),
    ] {
        let mut invalid = values.clone();
        invalid[3] = digest.into();
        assert!(contact::arguments(invalid).is_err());
    }
    for path in ["relative", "/", "/a/../b", "/a//b", "/a/./b"] {
        let mut invalid = values.clone();
        invalid[1] = path.into();
        assert!(contact::arguments(invalid).is_err());
    }
}

#[test]
fn old_modes_and_documents_cannot_silently_select_a_contact_prompt() {
    assert!(
        arguments(argv())
            .unwrap()
            .authentication
            .unwrap()
            .contact_prompt
            .is_none()
    );
    assert!(contact::arguments(argv()).is_err());
    assert!(arguments(contact_argv()).is_err());
    assert!(config::arguments(contact_argv()).is_err());
    let ordinary = [
        "--config",
        "/synthetic/profiles",
        "--authorize-client-sha256",
        DIGEST,
        "--trust-configured-wayland-desktop",
    ]
    .map(OsString::from);
    assert!(contact::arguments(prefix().into_iter().chain(ordinary)).is_err());
    assert!(contact::parse(input().as_bytes()).is_err());
    assert!(parse(document().as_bytes()).is_err());
}

#[test]
fn contact_and_credential_host_prefixes_compose_only_in_declared_order() {
    let host = [
        "--credential-host-config",
        "/synthetic/host-config",
        "--authorize-host-sha256",
        DIGEST,
    ]
    .map(OsString::from);
    let combined: Vec<_> = prefix()
        .into_iter()
        .chain(host.clone())
        .chain(argv())
        .collect();
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    {
        let auth = contact::arguments(combined.clone())
            .unwrap()
            .authentication
            .unwrap();
        assert_eq!(
            auth.contact_prompt.unwrap().configuration,
            Path::new("/synthetic/contact-config")
        );
        let credential = auth.credential_host.unwrap();
        assert_eq!(
            credential.configuration,
            Path::new("/synthetic/host-config")
        );
        assert_eq!(credential.digest, config::hex32(DIGEST).unwrap());
        assert!(
            host_arguments(host.clone().into_iter().chain(argv()))
                .unwrap()
                .authentication
                .unwrap()
                .contact_prompt
                .is_none()
        );
        assert!(host_arguments(host.clone().into_iter().chain(contact_argv())).is_err());
        for count in 0..combined.len() {
            assert!(contact::arguments(combined.iter().take(count).cloned()).is_err());
        }
        for index in 4..8 {
            let mut invalid = combined.clone();
            invalid[index] = "unrecognized".into();
            assert!(contact::arguments(invalid).is_err());
        }
    }
    #[cfg(not(feature = "native-linux-authentication-host-evidence"))]
    assert!(contact::arguments(combined).is_err());
    assert!(contact::arguments(host.into_iter().chain(contact_argv())).is_err());
}

#[test]
fn contact_document_is_bounded_exact_and_cannot_supply_digest_or_consent() {
    assert_eq!(
        contact::parse(document().as_bytes()).unwrap(),
        Path::new("/synthetic/contact-prompt")
    );
    for text in [
        String::new(),
        document().trim_end().to_owned(),
        document().replace('\n', "\r\n"),
        format!("{}\n", document()),
        format!("{}prompt=/other\n", document()),
        format!("{}prompt_sha256={DIGEST}\n", document()),
        format!("{}confirmed=true\n", document()),
        document().replace(".v1", ".v2"),
        document().replace("prompt=", "host="),
        document().replace("/synthetic/contact-prompt", "relative"),
        document().replace("/synthetic/contact-prompt", "/a/../b"),
        document().replace("/synthetic/contact-prompt", "/a//b"),
        document().lines().rev().collect::<Vec<_>>().join("\n") + "\n",
    ] {
        assert!(contact::parse(text.as_bytes()).is_err());
    }
    for byte in [0, b'\r', b'\t', 0x7f, 0xff] {
        let mut invalid = document().as_bytes().to_vec();
        invalid[1] = byte;
        assert!(contact::parse(&invalid).is_err());
    }
    assert!(contact::parse(&vec![b'\n'; config::MAX_CONFIG + 1]).is_err());
}

fn staged_fixture(root: &Root) -> (contact::Authorization, PathBuf, [u8; 64]) {
    let mut bytes = [0u8; 64];
    bytes[..4].copy_from_slice(b"\x7fELF");
    let program = root.file("contact-prompt", &bytes, 0o600);
    let text = format!(
        "wobbegong.native-profile-contact-prompt.v1\nprompt={}\n",
        program.display()
    );
    let configuration = root.file("contact-config", text.as_bytes(), 0o600);
    (
        contact::Authorization {
            configuration,
            digest: Sha256::digest(bytes).into(),
        },
        program,
        bytes,
    )
}

#[test]
fn contact_staging_preserves_private_document_and_regular_program_rules() {
    let root = Root::new();
    let (auth, program, _) = staged_fixture(&root);
    for mode in [0o400, 0o600] {
        files::set_permissions(&auth.configuration, files::Permissions::from_mode(mode)).unwrap();
        assert!(contact::stage(&auth).is_ok());
    }
    for mode in [0o644, 0o660, 0o700, 0o4600] {
        files::set_permissions(&auth.configuration, files::Permissions::from_mode(mode)).unwrap();
        assert!(contact::stage(&auth).is_err());
    }
    files::set_permissions(&auth.configuration, files::Permissions::from_mode(0o600)).unwrap();
    let link = root.0.join("config-hard-link");
    files::hard_link(&auth.configuration, &link).unwrap();
    assert!(contact::stage(&auth).is_err());
    files::remove_file(link).unwrap();
    // Program source modes/links do not supply authority. The unchanged staging
    // boundary hashes the actual copied bytes against the independent digest.
    for mode in [0o400, 0o600, 0o644, 0o755] {
        files::set_permissions(&program, files::Permissions::from_mode(mode)).unwrap();
        assert!(contact::stage(&auth).is_ok());
    }
    files::hard_link(&program, root.0.join("program-hard-link")).unwrap();
    assert!(contact::stage(&auth).is_ok());
    assert!(
        contact::stage(&contact::Authorization {
            configuration: auth.configuration.clone(),
            digest: [7; 32],
        })
        .is_err()
    );
    let alias = root.0.join("config-alias");
    symlink(&auth.configuration, &alias).unwrap();
    assert!(
        contact::stage(&contact::Authorization {
            configuration: alias,
            digest: auth.digest
        })
        .is_err()
    );
    let moved = root.0.join("original-prompt");
    files::rename(&program, &moved).unwrap();
    symlink(&moved, &program).unwrap();
    assert!(contact::stage(&auth).is_err());
    files::remove_file(&program).unwrap();
    nix::unistd::mkfifo(&program, nix::sys::stat::Mode::S_IRUSR).unwrap();
    assert!(contact::stage(&auth).is_err());
}

#[test]
fn contact_staging_refuses_wrong_bytes_and_retains_original_sealed_descriptor() {
    let root = Root::new();
    let (mut auth, program, bytes) = staged_fixture(&root);
    let sealed = contact::stage(&auth).unwrap();
    for digest in [[0; 32], [7; 32]] {
        auth.digest = digest;
        assert!(contact::stage(&auth).is_err());
    }
    auth.digest = Sha256::digest(bytes).into();
    files::write(&program, b"changed source").unwrap();
    assert!(contact::stage(&auth).is_err());
    files::remove_file(&program).unwrap();
    files::remove_file(&auth.configuration).unwrap();
    // Shape fixture only: inspect the retained descriptor, never execute it.
    let retained = File::from(sealed.executable_fd().try_clone_to_owned().unwrap());
    let mut observed = [0u8; 64];
    assert_eq!(retained.read_at(&mut observed, 0).unwrap(), bytes.len());
    assert_eq!(observed, bytes);
}

#[test]
fn contact_prefix_preserves_existing_profile_restrictions_and_roles() {
    let auth = contact::arguments(contact_argv())
        .unwrap()
        .authentication
        .unwrap();
    for intent in ["create-new", "resume-initialization"] {
        assert!(Prepared::stage(&auth, &profiles(intent)).is_err());
    }
    for intent in ["open-existing", "open-recovered"] {
        assert!(existing_profiles(&profiles(intent)).is_ok());
    }
    let mut empty = profiles("open-existing");
    empty.profiles[0] = None;
    assert!(Prepared::stage(&auth, &empty).is_err());
}
