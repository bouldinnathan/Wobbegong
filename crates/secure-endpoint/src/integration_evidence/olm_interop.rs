//! Isolated libolm wire evidence, never a product receiver or pickle importer.

use super::tests::{
    IdentityFixture, append_public_keys, event, identity_fixture, repository, signing, storage_keys,
};
use super::*;
use ed25519_dalek::Signer;
use hpke::{OpModeR, single_shot_open};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use vodozemac::olm::OlmMessage;
use wobbegong_secure_identity::{DeviceCredential, DevicePublicKeys, RecoveryAuthority};
use wobbegong_secure_wire::{DecodeLimits, decode_canonical_v1};

const MAX_LINE: usize = 140_000;

fn same(a: impl AsRef<[u8]>, b: impl AsRef<[u8]>) {
    let equal = a.as_ref() == b.as_ref();
    assert!(equal, "synthetic interop bytes differ");
}

fn hex(value: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(value.len() * 2);
    for byte in value {
        result.push(char::from(DIGITS[usize::from(byte >> 4)]));
        result.push(char::from(DIGITS[usize::from(byte & 15)]));
    }
    result
}

fn unhex(value: &[u8], maximum: usize) -> Result<Vec<u8>, ()> {
    if value.is_empty() || value.len() > maximum * 2 {
        return Err(());
    }
    let (pairs, rest) = value.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(());
    }
    pairs
        .iter()
        .map(|pair| {
            let digit = |byte| match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                _ => Err(()),
            };
            Ok(digit(pair[0])? * 16 + digit(pair[1])?)
        })
        .collect()
}

fn fields(line: &[u8]) -> Result<Vec<Vec<u8>>, ()> {
    if line.is_empty() || line.len() > MAX_LINE || line.last() != Some(&b'\n') {
        return Err(());
    }
    let line = &line[..line.len() - 1];
    if !line.iter().all(|byte| (32..=126).contains(byte)) {
        return Err(());
    }
    let parts: Vec<_> = line
        .split(|byte| *byte == b' ')
        .map(<[u8]>::to_vec)
        .collect();
    if parts.iter().any(Vec::is_empty) || parts.len() > 4 {
        return Err(());
    }
    Ok(parts)
}

struct Reference {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    public: [[u8; 32]; 3],
    finished: bool,
}

impl Reference {
    fn start() -> Self {
        let path = |name| {
            let value = PathBuf::from(std::env::var_os(name).expect("bounded runner required"));
            assert!(
                value.is_absolute() && value.is_file() && !value.is_symlink(),
                "invalid fixture input"
            );
            value
        };
        let python = path("WOBBEGONG_OLM_REFERENCE_PYTHON");
        let helper = path("WOBBEGONG_OLM_REFERENCE_HELPER");
        let library = path("WOBBEGONG_OLM_REFERENCE_LIBRARY");
        let digest =
            std::env::var("WOBBEGONG_OLM_REFERENCE_SHA256").expect("library digest required");
        assert_eq!(unhex(digest.as_bytes(), 32).unwrap().len(), 32);
        let mut child = Command::new(python)
            .args(["-I", "-S"])
            .arg(helper)
            .arg("--serve")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("WOBBEGONG_OLM_REFERENCE_LIBRARY", library)
            .env("WOBBEGONG_OLM_REFERENCE_SHA256", digest)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("native reference launch failed");
        let mut result = Self {
            input: child.stdin.take(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            public: [[0; 32]; 3],
            finished: false,
        };
        let hello = result.read();
        assert_eq!(hello.len(), 4);
        same(&hello[0], b"OLM-REFERENCE-V1");
        for (target, value) in result.public.iter_mut().zip(&hello[1..]) {
            *target = unhex(value, 32).unwrap().try_into().unwrap();
        }
        result
    }

    fn read(&mut self) -> Vec<Vec<u8>> {
        let mut line = Vec::new();
        self.output
            .by_ref()
            .take(u64::try_from(MAX_LINE + 1).unwrap())
            .read_until(b'\n', &mut line)
            .unwrap();
        fields(&line).expect("invalid bounded fixture response")
    }

    fn request(&mut self, value: &str) -> Vec<Vec<u8>> {
        assert!(
            value.len() < MAX_LINE && !value.contains(['\n', '\r']),
            "invalid fixture request"
        );
        writeln!(self.input.as_mut().unwrap(), "{value}").unwrap();
        self.read()
    }

    fn exact(&mut self, request: &str, expected: &[u8]) {
        let reply = self.request(request);
        assert_eq!(reply.len(), 1);
        same(&reply[0], expected);
    }

    fn opened(&mut self, request: &str, plain: &[u8], id: &str) {
        let reply = self.request(request);
        assert_eq!(reply.len(), 4);
        same(&reply[0], b"OPENED");
        same(&reply[1], hex(&Sha256::digest(plain)));
        same(&reply[2], plain.len().to_string());
        same(&reply[3], id);
    }

    fn reply(&mut self, index: usize) -> Vec<u8> {
        let response = self.request(&format!("REPLY {index}"));
        assert_eq!(response.len(), 2);
        same(&response[0], b"FRAME");
        unhex(&response[1], MAX_OLM_MESSAGE_FRAME_BYTES_V1).unwrap()
    }

    fn reject_first(&mut self, sender: &str, first: &[u8]) {
        self.exact(
            &format!("REJECT-FIRST {} {}", hex(&[99; 32]), hex(first)),
            b"REFUSED",
        );
        for bad in mutations(first).into_iter().take(8) {
            self.exact(&format!("REJECT-FIRST {sender} {}", hex(&bad)), b"REFUSED");
        }
    }

    fn finish(mut self, counts: &[&[u8]; 3]) {
        writeln!(self.input.take().unwrap(), "DONE").unwrap();
        let result = self.read();
        assert_eq!(result.len(), 4);
        same(&result[0], b"DONE");
        for (actual, expected) in result[1..].iter().zip(counts) {
            same(actual, expected);
        }
        let mut trailing = [0; 1];
        assert_eq!(self.output.read(&mut trailing).unwrap(), 0);
        assert!(
            self.child.wait().unwrap().success(),
            "fixture did not complete"
        );
        self.finished = true;
    }
}

impl Drop for Reference {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

struct Recipient {
    manifest: DeviceManifest,
    route: RecipientRoute,
    private: <RouteKem as KemTrait>::PrivateKey,
    bundle: OlmOneTimePrekeyBundleV1,
}

impl Recipient {
    fn new(public: [[u8; 32]; 3]) -> Self {
        let identity = signing(61);
        let recovery = signing(62);
        let authorization = signing(63);
        let device = DeviceId::from_bytes([64; 32]);
        let (private, route_public) = RouteKem::gen_keypair();
        let route_key = route_public.to_bytes().as_slice().try_into().unwrap();
        let keys = DevicePublicKeys::from_bytes(
            authorization.verifying_key().to_bytes(),
            public[0],
            public[1],
            signing(65).verifying_key().to_bytes(),
            route_key,
        )
        .unwrap();
        let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
        statement.extend_from_slice(&device.to_bytes());
        append_public_keys(&mut statement, &keys);
        let proof = authorization.sign(&statement).to_bytes();
        let credential = DeviceCredential::from_signed_parts(device, keys.clone(), proof).unwrap();
        let root = IdentityRoot::from_bytes(identity.verifying_key().to_bytes()).unwrap();
        let authority = RecoveryAuthority::from_bytes(recovery.verifying_key().to_bytes()).unwrap();
        let mut genesis = b"wobbegong.secure-v1.identity-genesis\0".to_vec();
        genesis.extend_from_slice(&authority.to_bytes());
        genesis.extend_from_slice(&device.to_bytes());
        append_public_keys(&mut genesis, &keys);
        genesis.extend_from_slice(&proof);
        genesis.push(1);
        let manifest = DeviceManifest::from_genesis_parts(
            root,
            authority,
            credential,
            identity.sign(&genesis).to_bytes(),
        )
        .unwrap();
        let expiry = ExpiryBucket::new(1000).unwrap();
        let signed = olm_one_time_prekey_authorization_statement(
            root,
            device,
            manifest.generation(),
            manifest.manifest_hash(),
            public[0],
            public[2],
            expiry,
        )
        .unwrap();
        let bundle = OlmOneTimePrekeyBundleV1::from_signed_parts(
            root,
            device,
            manifest.generation(),
            manifest.manifest_hash(),
            public[0],
            public[2],
            expiry,
            authorization.sign(&signed).to_bytes(),
        )
        .unwrap();
        let route = RecipientRoute::from_parts(
            device,
            route_key,
            1,
            RouteDirection::Outbound,
            crate::OpaqueRouteHandle::from_bytes([71; 32]),
            crate::Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        Self {
            manifest,
            route,
            private,
            bundle,
        }
    }

    fn binding(&self) -> EvidenceRecipientBinding<'_> {
        EvidenceRecipientBinding::new(
            &self.manifest,
            self.route.recipient_device,
            self.route.recipient_prekey,
        )
    }

    fn unwrap(&self, submission: &SealedSubmission) -> Vec<u8> {
        let carrier =
            decode_canonical_v1(submission.ciphertext().as_bytes(), DecodeLimits::default())
                .unwrap();
        let path = decode_canonical_path_hpke_frame_v1(
            carrier.envelope().exact_canonical_ciphertext_bytes(),
            MAX_PATH_HPKE_FRAME_BYTES_V1,
        )
        .unwrap();
        let encapsulated =
            <RouteKem as KemTrait>::EncappedKey::from_bytes(&path.encapsulated_key()).unwrap();
        single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            &self.private,
            &encapsulated,
            &route_info(&self.route),
            path.ciphertext(),
            &route_aad(submission.durable_operation_id(), &self.route),
        )
        .unwrap()
    }
}

fn committed(
    endpoint: &mut AtomicDmEvidenceEndpoint,
    repository: &mut RepositoryContractModel,
    author: &IdentityFixture,
    recipient: &Recipient,
    index: u8,
    body: &str,
) -> (Vec<u8>, Vec<u8>) {
    let dm = event(author, index, body);
    let routes = [recipient.route.clone()];
    let keys = storage_keys();
    let anchor = repository.anchor();
    let result = endpoint
        .prepare_and_commit_dm(
            repository,
            &AtomicDmEvidenceRequest::new(
                anchor,
                ExpiryBucket::new(800).unwrap(),
                &author.manifest,
                &recipient.manifest,
                &dm,
                &routes,
                &keys,
            ),
        )
        .unwrap();
    assert_eq!(result.submissions().len(), 1);
    assert!(!result.may_report_local_durable());
    (
        recipient.unwrap(&result.submissions()[0]),
        encode_dm_text_event(&dm),
    )
}

fn native(frame: &[u8]) -> OlmMessage {
    let parsed =
        decode_canonical_olm_message_frame_v1(frame, MAX_OLM_MESSAGE_FRAME_BYTES_V1).unwrap();
    OlmMessage::from_parts(parsed.message_type(), parsed.native_bytes()).unwrap()
}

fn counter(frame: &[u8], expected_type: usize, expected_counter: u64) {
    let message = native(frame);
    let (kind, _) = message.to_parts();
    assert_eq!(kind, expected_type);
    let index = match message {
        OlmMessage::Normal(value) => value.chain_index(),
        OlmMessage::PreKey(value) => value.message().chain_index(),
    };
    assert_eq!(index, expected_counter);
}

fn mutations(frame: &[u8]) -> Vec<Vec<u8>> {
    let frame =
        decode_canonical_olm_message_frame_v1(frame, MAX_OLM_MESSAGE_FRAME_BYTES_V1).unwrap();
    let value = frame.native_bytes();
    assert!(value.len() > 8);
    let mut result = Vec::new();
    for index in value.len() - 8..value.len() {
        let mut changed = value.to_vec();
        changed[index] ^= 1;
        result.push(encode_native_olm(frame.message_type(), &changed).unwrap());
    }
    result.push(encode_native_olm(frame.message_type(), &value[..value.len() - 1]).unwrap());
    let mut longer = value.to_vec();
    longer.push(0);
    result.push(encode_native_olm(frame.message_type(), &longer).unwrap());
    result
}

fn reject(session: &Session, frame: &[u8]) {
    let parsed =
        decode_canonical_olm_message_frame_v1(frame, MAX_OLM_MESSAGE_FRAME_BYTES_V1).unwrap();
    if let Ok(message) = OlmMessage::from_parts(parsed.message_type(), parsed.native_bytes()) {
        let mut copy = clone_session(session, storage_keys().pickle).unwrap();
        assert!(
            copy.decrypt(&message).is_err(),
            "native tamper/replay was accepted"
        );
    }
}

fn payload(index: usize) -> Vec<u8> {
    (0..[1, 257, 8192][index])
        .map(|i| u8::try_from((i * 73 + index * 17) % 256).unwrap())
        .collect()
}

#[test]
fn reference_protocol_admission_is_bounded() {
    same(unhex(b"00ff", 2).unwrap(), [0, 255]);
    for value in [b"".as_slice(), b"Ff", b"a", b"ff ", b"ffffff"] {
        assert!(unhex(value, 2).is_err());
    }
    assert_eq!(fields(b"DONE 1 2 3\n").unwrap().len(), 4);
    for value in [
        b"".as_slice(),
        b"DONE",
        b"DONE\r\n",
        b"DONE \n",
        b"A B C D E\n",
        b"A\0\n",
    ] {
        assert!(fields(value).is_err());
    }
    assert!(fields(&vec![b'a'; MAX_LINE + 1]).is_err());
    const {
        assert!(!PRODUCTION_REMOTE_SEND_ENABLED);
        assert!(!PRODUCTION_ATOMIC_DM_PREPARE_ENABLED);
    }
}

#[test]
#[ignore = "requires bounded run_olm_interop.py and isolated public-fixture libolm"]
fn actual_sender_and_restored_ratchet_interoperate() {
    let mut reference = Reference::start();
    let recipient = Recipient::new(reference.public);
    let author = identity_fixture(81, 82, 83, 84, [85; 32]);
    let sender =
        EvidenceSenderAccount::new(&author.olm_account, &author.manifest, author.device_id);
    let mut endpoint = AtomicDmEvidenceEndpoint::new();
    let handle = endpoint
        .insert_new_outbound_session(
            &sender,
            &recipient.binding(),
            &recipient.bundle,
            ExpiryBucket::new(800).unwrap(),
        )
        .unwrap();
    let mut repository = repository();
    let id = endpoint.sessions[&recipient.route.recipient_device]
        .session
        .session_id();
    let (first, plain) = committed(&mut endpoint, &mut repository, &author, &recipient, 91, "a");
    counter(&first, 0, 0);
    let author_key = hex(&author.olm_account.curve25519_key().to_bytes());
    reference.reject_first(&author_key, &first);
    reference.opened(&format!("ACCEPT {author_key} {}", hex(&first)), &plain, &id);
    reference.exact(&format!("REJECT {}", hex(&first)), b"REFUSED");
    let second = committed(
        &mut endpoint,
        &mut repository,
        &author,
        &recipient,
        92,
        &"b".repeat(257),
    );
    let third = committed(
        &mut endpoint,
        &mut repository,
        &author,
        &recipient,
        93,
        &"🦈".repeat(2048),
    );
    counter(&second.0, 0, 1);
    counter(&third.0, 0, 2);
    reference.opened(&format!("OPEN {}", hex(&third.0)), &third.1, &id);
    reference.opened(&format!("OPEN {}", hex(&second.0)), &second.1, &id);
    reference.exact(&format!("REJECT {}", hex(&second.0)), b"REFUSED");
    reference.exact("RESTORE", b"RESTORED");
    let mut restored = AtomicDmEvidenceEndpoint::new();
    restored
        .restore_committed_session(
            &repository,
            repository.anchor(),
            &sender,
            &recipient.binding(),
            handle,
            &storage_keys(),
        )
        .unwrap();
    drop(endpoint);
    let fourth = committed(
        &mut restored,
        &mut repository,
        &author,
        &recipient,
        94,
        "after restore",
    );
    counter(&fourth.0, 0, 3);
    reference.opened(&format!("OPEN {}", hex(&fourth.0)), &fourth.1, &id);
    let anchor = repository.anchor();
    let exact = committed(
        &mut restored,
        &mut repository,
        &author,
        &recipient,
        94,
        "after restore",
    );
    same(&exact.0, &fourth.0);
    assert_eq!(repository.anchor(), anchor);
    assert_eq!(repository.ratchet_version(handle), Some(4));
    reference.exact(&format!("REJECT {}", hex(&exact.0)), b"REFUSED");
    // Reverse messages affect only this disposable session clone. No incoming
    // endpoint transaction or live-endpoint receive mutation is implemented.
    let mut peer = clone_session(
        &restored.sessions[&recipient.route.recipient_device].session,
        storage_keys().pickle,
    )
    .unwrap();
    fixture_bidirectional(&mut reference, &mut peer, &id);
    assert!(
        !restored.sessions[&recipient.route.recipient_device]
            .session
            .has_received_message()
    );
    reference.finish(&[b"7", b"25", b"2"]);
    println!("\nwobbegong-olm-interop-v1:sender:4:3:25:13");
}

fn fixture_bidirectional(reference: &mut Reference, peer: &mut Session, id: &str) {
    let replies: Vec<_> = (0..3).map(|index| reference.reply(index)).collect();
    for (index, frame) in replies.iter().enumerate() {
        counter(frame, 1, u64::try_from(index).unwrap());
    }
    for bad in mutations(&replies[0]) {
        reject(peer, &bad);
    }
    for index in [2, 0, 1] {
        same(
            peer.decrypt(&native(&replies[index])).unwrap(),
            payload(index),
        );
        *peer = clone_session(peer, storage_keys().pickle).unwrap();
    }
    for frame in &replies {
        reject(peer, frame);
    }
    let sent: Vec<_> = (0..3)
        .map(|index| {
            let (kind, bytes) = peer.encrypt(payload(index)).unwrap().to_parts();
            encode_native_olm(kind, &bytes).unwrap()
        })
        .collect();
    for (index, frame) in sent.iter().enumerate() {
        counter(frame, 1, u64::try_from(index).unwrap());
    }
    for bad in mutations(&sent[0]) {
        reference.exact(&format!("REJECT {}", hex(&bad)), b"REFUSED");
    }
    reference.opened(&format!("OPEN {}", hex(&sent[2])), &payload(2), id);
    reference.exact("RESTORE", b"RESTORED");
    for index in [0, 1] {
        reference.opened(&format!("OPEN {}", hex(&sent[index])), &payload(index), id);
    }
    for frame in &sent {
        reference.exact(&format!("REJECT {}", hex(frame)), b"REFUSED");
    }
}

#[test]
#[ignore = "requires bounded run_olm_interop.py and isolated public-fixture libolm"]
fn libolm_initiates_a_fresh_vodozemac_session() {
    let mut reference = Reference::start();
    let mut account = Account::new();
    account.generate_one_time_keys(1);
    let one_time_key = account.one_time_keys().values().next().unwrap().to_bytes();
    reference.exact(
        &format!(
            "OUTBOUND {} {}",
            hex(&account.curve25519_key().to_bytes()),
            hex(&one_time_key)
        ),
        b"OUTBOUND",
    );
    let first = reference.reply(0);
    counter(&first, 0, 0);
    let OlmMessage::PreKey(message) = native(&first) else {
        panic!("prekey required");
    };
    assert!(
        account
            .create_inbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes([99; 32]),
                &message
            )
            .is_err()
    );
    let result = account
        .create_inbound_session(
            SessionConfig::version_1(),
            Curve25519PublicKey::from_bytes(reference.public[0]),
            &message,
        )
        .unwrap();
    same(result.plaintext, payload(0));
    assert!(account.one_time_keys().is_empty());
    let mut session = result.session;
    assert!(
        account
            .create_inbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes(reference.public[0]),
                &message
            )
            .is_err()
    );
    reject(&session, &first);
    let second = reference.reply(1);
    counter(&second, 0, 1);
    same(session.decrypt(&native(&second)).unwrap(), payload(1));
    let (kind, bytes) = session.encrypt(payload(0)).unwrap().to_parts();
    let response = encode_native_olm(kind, &bytes).unwrap();
    counter(&response, 1, 0);
    reference.opened(
        &format!("OPEN {}", hex(&response)),
        &payload(0),
        &session.session_id(),
    );
    reference.exact(&format!("REJECT {}", hex(&response)), b"REFUSED");
    reference.exact("RESTORE", b"RESTORED");
    session = clone_session(&session, storage_keys().pickle).unwrap();
    let third = reference.reply(2);
    counter(&third, 1, 0);
    for bad in mutations(&third) {
        reject(&session, &bad);
    }
    same(session.decrypt(&native(&third)).unwrap(), payload(2));
    reject(&session, &third);
    reference.finish(&[b"1", b"1", b"1"]);
    println!("\nwobbegong-olm-interop-v1:initiator:3:1:1:14");
}
