// This module is also compiled as an opt-in fixture for client integration tests.
#[allow(
    clippy::wildcard_imports,
    reason = "shared test fixture uses its parent protocol scope"
)]
use super::*;
use std::time::Instant;

const XML: &str = r#"<node><interface name="org.freedesktop.portal.ScreenCast">
<method name="CreateSession"><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>
<method name="SelectSources"><arg type="o" direction="in"/><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>
<method name="Start"><arg type="o" direction="in"/><arg type="s" direction="in"/><arg type="a{sv}" direction="in"/><arg type="o" direction="out"/></method>
<method name="OpenPipeWireRemote"><arg type="o" direction="in"/><arg type="a{sv}" direction="in"/><arg type="h" direction="out"/></method>
</interface></node>"#;

fn fixture_node() -> u32 {
    let node = std::env::var("WBG_PORTAL_PIPEWIRE_NODE")
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(node, 0);
    node
}

#[test]
fn remote_descriptor_requires_exact_shape_and_single_valid_handle() {
    use std::os::unix::net::UnixStream;
    let (client, server) = UnixStream::pair().unwrap();
    let descriptors = gio::UnixFDList::from_array([client]);
    for reply in [
        (0u32,).to_variant(),
        (glib::variant::Handle(-1),).to_variant(),
        (glib::variant::Handle(1),).to_variant(),
    ] {
        assert_eq!(
            remote_descriptor(&reply, Some(descriptors.clone())).unwrap_err(),
            Failure::Protocol
        );
    }
    let reply = (glib::variant::Handle(0),).to_variant();
    assert_eq!(
        remote_descriptor(&reply, None).unwrap_err(),
        Failure::Protocol
    );
    assert_eq!(
        remote_descriptor(&reply, Some(gio::UnixFDList::new())).unwrap_err(),
        Failure::Protocol
    );
    let (extra, _) = UnixStream::pair().unwrap();
    let two = gio::UnixFDList::new();
    two.append(&server).unwrap();
    two.append(&extra).unwrap();
    assert_eq!(
        remote_descriptor(&reply, Some(two)).unwrap_err(),
        Failure::Protocol
    );
    let fd = remote_descriptor(&reply, Some(descriptors)).unwrap();
    drop(fd);
}

#[test]
#[ignore = "requires native Unix socket writes outside the local sandbox"]
fn remote_descriptor_preserves_channel() {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixStream,
    };
    let (client, mut server) = UnixStream::pair().unwrap();
    let fd = remote_descriptor(
        &(glib::variant::Handle(0),).to_variant(),
        Some(gio::UnixFDList::from_array([client])),
    )
    .unwrap();
    let mut receiver = UnixStream::from(fd);
    receiver
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    server.write_all(b"fd").unwrap();
    let mut bytes = [0; 2];
    receiver.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"fd");
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Success,
    Cancel,
    WrongPath,
    WrongSession,
    TwoStreams,
    Oversized,
    Malformed,
    Duplicate,
    Impostor,
    Pending,
}

pub struct Fixture {
    remote: Rc<remote::RemoteControl>,
    parent: Rc<RefCell<Option<String>>>,
    server: PrivateBus,
    impostor: PrivateBus,
    registration: gio::RegistrationId,
    mode: Rc<Cell<Mode>>,
    calls: Rc<RefCell<Vec<String>>>,
    last: Rc<RefCell<Option<(String, String, String)>>>,
}

async fn bus_call(
    connection: &gio::DBusConnection,
    method: &str,
    parameters: glib::Variant,
) -> glib::Variant {
    connection
        .call_future(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            method,
            Some(&parameters),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            1000,
        )
        .await
        .unwrap()
}

fn response(connection: &gio::DBusConnection, sender: &str, path: &str, value: &glib::Variant) {
    connection
        .emit_signal(
            Some(sender),
            path,
            "org.freedesktop.portal.Request",
            "Response",
            Some(value),
        )
        .unwrap();
}

fn result_values(
    mode: Mode,
    method: &str,
    parameters: &glib::Variant,
    opts: &Dict,
    session: &str,
    native: bool,
) -> Dict {
    let mut values = Dict::new();
    if method == "CreateSession" {
        assert_eq!(
            opts.get("session_handle_token")
                .unwrap()
                .get::<String>()
                .unwrap(),
            "wbg_session"
        );
        values.insert(
            "session_handle".into(),
            if mode == Mode::WrongSession {
                "/wrong".to_variant()
            } else {
                session.to_variant()
            },
        );
    } else {
        assert_eq!(
            parameters
                .child_value(0)
                .get::<ObjectPath>()
                .unwrap()
                .as_str(),
            session
        );
        if method == "SelectSources" {
            assert_eq!(opts.get("types").unwrap().get::<u32>(), Some(3));
            assert_eq!(opts.get("multiple").unwrap().get::<bool>(), Some(false));
            assert_eq!(opts.get("persist_mode").unwrap().get::<u32>(), Some(0));
            assert!(!opts.contains_key("restore_token"));
        } else {
            let parent = parameters.child_value(1).get::<String>().unwrap();
            if native {
                assert!(parent.starts_with("wayland:") || parent.starts_with("x11:"));
            } else {
                assert_eq!(parent, "wayland:fixture");
            }
            let streams =
                vec![(fixture_node(), Dict::new()); if mode == Mode::TwoStreams { 2 } else { 1 }];
            values.insert("streams".into(), streams.to_variant());
        }
    }
    values
}

impl Fixture {
    async fn new(address: &str) -> Self {
        Self::create(address, false).await
    }

    pub async fn native(address: &str) -> Self {
        Self::create(address, true).await
    }

    async fn create(address: &str, native: bool) -> Self {
        let server = PrivateBus::connect(address).await.unwrap();
        let impostor = PrivateBus::connect(address).await.unwrap();
        let connection = server.connection().unwrap();
        assert_eq!(
            bus_call(connection, "RequestName", (DESKTOP, 4u32).to_variant())
                .await
                .get::<(u32,)>(),
            Some((1,))
        );
        let mode = Rc::new(Cell::new(Mode::Success));
        let calls = Rc::new(RefCell::new(Vec::new()));
        let last = Rc::new(RefCell::new(None));
        let parent = Rc::new(RefCell::new(None));
        let recorded_parent = parent.clone();
        let remote = Rc::new(remote::RemoteControl::default());
        let remote_call = remote.clone();
        let info = gio::DBusNodeInfo::for_xml(XML)
            .unwrap()
            .lookup_interface(SCREENCAST)
            .unwrap();
        let foreign = impostor.connection().unwrap().clone();
        let m = mode.clone();
        let c = calls.clone();
        let l = last.clone();
        let registration = connection
            .register_object(ROOT, &info)
            .method_call(
                move |connection, sender, _, _, method, parameters, invocation| {
                    c.borrow_mut().push(method.to_owned());
                    let sender = sender.unwrap();
                    let component = sender.strip_prefix(':').unwrap().replace('.', "_");
                    let session = format!("{ROOT}/session/{component}/wbg_session");
                    if method == "OpenPipeWireRemote" {
                        remote_call.reply(&parameters, &session, invocation);
                        return;
                    }
                    let index = match method {
                        "CreateSession" => 0,
                        "SelectSources" => 1,
                        "Start" => 2,
                        _ => panic!("unexpected method"),
                    };
                    let opts = parameters.child_value(index).get::<Dict>().unwrap();
                    let token = opts.get("handle_token").unwrap().get::<String>().unwrap();
                    let path = format!("{ROOT}/request/{component}/{token}");
                    let mut values =
                        result_values(m.get(), method, &parameters, &opts, &session, native);
                    if method == "Start" {
                        *recorded_parent.borrow_mut() = parameters.child_value(1).get::<String>();
                        *l.borrow_mut() = Some((sender.to_owned(), path.clone(), session));
                    }
                    if m.get() == Mode::Oversized {
                        values.insert("oversized".into(), "x".repeat(RESPONSE_LIMIT).to_variant());
                    }
                    let code = u32::from(m.get() == Mode::Cancel);
                    let value = (code, values).to_variant();
                    if m.get() == Mode::Impostor {
                        response(&foreign, sender, &path, &(1u32, Dict::new()).to_variant());
                    }
                    let malformed = ("bad",).to_variant();
                    if !(m.get() == Mode::Pending && method == "Start") {
                        response(
                            &connection,
                            sender,
                            &path,
                            if m.get() == Mode::Malformed {
                                &malformed
                            } else {
                                &value
                            },
                        );
                        if m.get() == Mode::Duplicate {
                            response(&connection, sender, &path, &value);
                        }
                    }
                    // Deliberately emit Response before the method return to test the race.
                    let returned = ObjectPath::try_from(if m.get() == Mode::WrongPath {
                        "/wrong".to_owned()
                    } else {
                        path
                    })
                    .unwrap();
                    invocation.return_value(Some(&(returned,).to_variant()));
                },
            )
            .build()
            .unwrap();
        Self {
            remote,
            parent,
            server,
            impostor,
            registration,
            mode,
            calls,
            last,
        }
    }

    #[must_use]
    pub fn selected_parent(&self) -> Option<String> {
        self.parent.borrow().clone()
    }
    pub fn hold_start(&self) {
        self.mode.set(Mode::Pending);
        self.calls.borrow_mut().clear();
    }
    #[must_use]
    pub fn start_waiting(&self) -> bool {
        self.mode.get() == Mode::Pending
            && self.calls.borrow().iter().any(|method| method == "Start")
    }
    pub fn allow_start(&self) {
        self.mode.set(Mode::Success);
    }
    /// Emits revocation for the selected synthetic session.
    ///
    /// # Panics
    /// Panics if no session was selected or the owned fixture bus refuses it.
    pub fn revoke_selected(&self) {
        let (name, _, session) = self.last.borrow().clone().unwrap();
        self.server
            .connection()
            .unwrap()
            .emit_signal(
                Some(&name),
                &session,
                "org.freedesktop.portal.Session",
                "Closed",
                Some(&(Dict::new(),).to_variant()),
            )
            .unwrap();
    }
    pub async fn shutdown(self) {
        fixture_terminal(self).await;
    }

    async fn revoke_and_close(&self, selected: PortalSession, name: &str) {
        assert_eq!(
            self.calls.borrow().as_slice(),
            [
                "CreateSession",
                "SelectSources",
                "Start",
                "OpenPipeWireRemote"
            ]
        );
        assert!(selected.check().is_ok());
        let (_, _, session) = self.last.borrow().clone().unwrap();
        self.server
            .connection()
            .unwrap()
            .emit_signal(
                Some(name),
                &session,
                "org.freedesktop.portal.Session",
                "Closed",
                Some(&(Dict::new(),).to_variant()),
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while selected.check().is_ok() {
            assert!(Instant::now() < deadline);
            glib::timeout_future(Duration::from_millis(5)).await;
        }
        let done = Rc::new(Cell::new(None));
        let cb = done.clone();
        selected.close(move |result| cb.set(Some(result)));
        self.absent(name).await;
        // Daemon-side disappearance can precede dispatch of our local close
        // callback. Require both witnesses within the original deadline.
        while done.get().is_none() {
            assert!(Instant::now() < deadline);
            glib::timeout_future(Duration::from_millis(5)).await;
        }
        assert_eq!(done.get(), Some(Ok(())));
    }

    async fn owner_loss(&self, address: &str) {
        self.mode.set(Mode::Success);
        let bus = PrivateBus::connect(address).await.unwrap();
        let name = bus.connection().unwrap().unique_name().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let selected = PortalSession::select(
            bus,
            "wayland:fixture",
            &mut || {
                if Instant::now() < deadline {
                    Ok(())
                } else {
                    Err(Failure::Cancelled)
                }
            },
            &mut |_| Ok(()),
        )
        .await
        .unwrap();
        bus_call(
            self.server.connection().unwrap(),
            "ReleaseName",
            (DESKTOP,).to_variant(),
        )
        .await;
        let deadline = Instant::now() + Duration::from_secs(2);
        while selected.check().is_ok() {
            assert!(Instant::now() < deadline);
            glib::timeout_future(Duration::from_millis(5)).await;
        }
        drop(selected);
        self.absent(&name).await;
    }

    async fn absent(&self, name: &str) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (present,) = bus_call(
                self.server.connection().unwrap(),
                "NameHasOwner",
                (name,).to_variant(),
            )
            .await
            .get::<(bool,)>()
            .unwrap();
            if !present {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "private client disconnect deadline"
            );
            glib::timeout_future(Duration::from_millis(5)).await;
        }
    }
}

async fn terminal(bus: PrivateBus) {
    let done = Rc::new(Cell::new(None));
    let cb = done.clone();
    bus.close(move |result| cb.set(Some(result)));
    let deadline = Instant::now() + Duration::from_secs(2);
    while done.get().is_none() {
        assert!(Instant::now() < deadline);
        glib::timeout_future(Duration::from_millis(5)).await;
    }
    assert_eq!(done.get(), Some(Ok(())));
}

#[test]
fn response_decoding_rejects_wrong_shapes_codes_and_oversize() {
    for value in [
        "wrong".to_variant(),
        (3u32, Dict::new()).to_variant(),
        (
            0u32,
            HashMap::from([("large".to_owned(), "x".repeat(RESPONSE_LIMIT).to_variant())]),
        )
            .to_variant(),
    ] {
        assert!(matches!(decode_response(&value), Err(Failure::Protocol)));
    }
    assert!(matches!(
        decode_response(&(1u32, Dict::new()).to_variant()),
        Err(Failure::Cancelled)
    ));
    assert!(matches!(
        decode_response(&(2u32, Dict::new()).to_variant()),
        Err(Failure::Request)
    ));
}

#[test]
#[ignore = "requires an explicitly owned isolated D-Bus daemon and mock portal"]
fn isolated_portal_protocol_matrix() {
    let address = std::env::var("WBG_PORTAL_TEST_BUS").unwrap();
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| {
            context.block_on(async {
                let fixture = Fixture::new(&address).await;
                for mode in [
                    Mode::Success,
                    Mode::Cancel,
                    Mode::WrongPath,
                    Mode::WrongSession,
                    Mode::TwoStreams,
                    Mode::Oversized,
                    Mode::Malformed,
                    Mode::Duplicate,
                    Mode::Impostor,
                    Mode::Pending,
                ] {
                    fixture.mode.set(mode);
                    fixture.calls.borrow_mut().clear();
                    let bus = PrivateBus::connect(&address).await.unwrap();
                    let name = bus.connection().unwrap().unique_name().unwrap();
                    let deadline = Instant::now() + Duration::from_secs(3);
                    let mut pending_since = None;
                    let mut guard = || {
                        if mode == Mode::Pending
                            && fixture.calls.borrow().iter().any(|c| c == "Start")
                        {
                            let start = pending_since.get_or_insert_with(Instant::now);
                            if start.elapsed() >= Duration::from_millis(50) {
                                return Err(Failure::Cancelled);
                            }
                        }
                        if Instant::now() >= deadline {
                            return Err(Failure::Cancelled);
                        }
                        Ok(())
                    };
                    let selected =
                        PortalSession::select(bus, "wayland:fixture", &mut guard, &mut |_| Ok(()))
                            .await;
                    if matches!(mode, Mode::Success | Mode::Impostor) {
                        fixture.revoke_and_close(selected.unwrap(), &name).await;
                    } else if matches!(mode, Mode::Cancel | Mode::Pending) {
                        assert!(matches!(selected, Err(Failure::Cancelled)));
                    } else {
                        assert!(matches!(selected, Err(Failure::Protocol)));
                    }
                    fixture.absent(&name).await;
                    if mode == Mode::Pending {
                        let (sender, path, _) = fixture.last.borrow().clone().unwrap();
                        response(
                            fixture.server.connection().unwrap(),
                            &sender,
                            &path,
                            &(
                                0u32,
                                HashMap::from([(
                                    "streams".to_owned(),
                                    vec![(fixture_node(), Dict::new())].to_variant(),
                                )]),
                            )
                                .to_variant(),
                        );
                    }
                }
                fixture.owner_loss(&address).await;
                fixture
                    .server
                    .connection()
                    .unwrap()
                    .unregister_object(fixture.registration)
                    .unwrap();
                terminal(fixture.impostor).await;
                terminal(fixture.server).await;
            });
        })
        .unwrap();
}

async fn idle<C: Copy + Eq>(owner: &Rc<RefCell<crate::portal_owner::Owner<C>>>) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while owner.borrow().phase() != crate::portal_owner::Phase::Idle {
        assert!(Instant::now() < deadline, "cleanup witness deadline");
        glib::timeout_future(Duration::from_millis(5)).await;
    }
}

async fn fixture_terminal(fixture: Fixture) {
    fixture
        .server
        .connection()
        .unwrap()
        .unregister_object(fixture.registration)
        .unwrap();
    terminal(fixture.impostor).await;
    terminal(fixture.server).await;
}

#[test]
#[ignore = "requires isolated D-Bus and mock portal; uses real synthetic core call handles"]
fn isolated_attempt_core_retirement_and_old_handle_drop() {
    use crate::{
        portal_attempt::Attempt,
        portal_owner::{Owner, Phase},
    };
    use core_api::{CLIENT_CORE_API_VERSION, ClientCoreApi, SyntheticUnlockApproval};
    let address = std::env::var("WBG_PORTAL_TEST_BUS").unwrap();
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| {
            context.block_on(async {
                let fixture = Fixture::new(&address).await;
                for loss in 0..3 {
                    let mut core = ClientCoreApi::new().unwrap();
                    let negotiated = core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
                    let profile = core.create_synthetic_profile(negotiated).unwrap().handle;
                    let mut session = core.open_session(negotiated, profile).unwrap();
                    core.simulate_second_device_approval(profile).unwrap();
                    core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
                        .unwrap();
                    let call = core.begin_synthetic_call(session).unwrap();
                    let owner = Rc::new(RefCell::new(Owner::new().unwrap()));
                    let mut attempt =
                        Attempt::select(owner.clone(), call, &address, "wayland:fixture", || {
                            core.synthetic_call_view(call).ok().map(|_| call)
                        })
                        .await
                        .unwrap();
                    assert_eq!(owner.borrow().phase(), Phase::Active);
                    assert!(attempt.check(Some(call)).is_ok());
                    assert!(matches!(
                        Attempt::select(owner.clone(), call, &address, "wayland:fixture", || Some(
                            call
                        ))
                        .await,
                        Err(Failure::Busy)
                    ));
                    match loss {
                        0 => {
                            core.lock_profile(profile).unwrap();
                        }
                        1 => {
                            core.end_synthetic_call(call).unwrap();
                        }
                        _ => {
                            core.close_session(session).unwrap();
                        }
                    }
                    assert!(
                        attempt
                            .check(core.synthetic_call_view(call).ok().map(|_| call))
                            .is_err()
                    );
                    assert_eq!(owner.borrow().phase(), Phase::Closing);
                    assert!(matches!(
                        Attempt::select(owner.clone(), call, &address, "wayland:fixture", || Some(
                            call
                        ))
                        .await,
                        Err(Failure::Busy)
                    ));
                    idle(&owner).await;
                    let (name, _, _) = fixture.last.borrow().clone().unwrap();
                    fixture.absent(&name).await;
                    if loss == 0 {
                        core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
                            .unwrap();
                    }
                    if loss == 2 {
                        session = core.open_session(negotiated, profile).unwrap();
                    }
                    let replacement = core.begin_synthetic_call(session).unwrap();
                    assert_ne!(replacement, call);
                    let mut next = Attempt::select(
                        owner.clone(),
                        replacement,
                        &address,
                        "wayland:fixture",
                        || {
                            core.synthetic_call_view(replacement)
                                .ok()
                                .map(|_| replacement)
                        },
                    )
                    .await
                    .unwrap();
                    drop(attempt); // Delayed old handle must not cancel the new selection.
                    assert!(next.check(Some(replacement)).is_ok());
                    assert_eq!(owner.borrow().phase(), Phase::Active);
                    next.cancel();
                    idle(&owner).await;
                }
                fixture_terminal(fixture).await;
            });
        })
        .unwrap();
}

#[test]
#[ignore = "requires isolated D-Bus and mock portal"]
fn isolated_attempt_pending_future_drop_waits_for_cleanup() {
    use crate::{
        portal_attempt::Attempt,
        portal_owner::{Owner, Phase},
    };
    let address = std::env::var("WBG_PORTAL_TEST_BUS").unwrap();
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| {
            context.block_on(async {
                let fixture = Fixture::new(&address).await;
                fixture.mode.set(Mode::Pending);
                let owner = Rc::new(RefCell::new(Owner::new().unwrap()));
                let mut pending = Box::pin(Attempt::select(
                    owner.clone(),
                    7,
                    &address,
                    "wayland:fixture",
                    || Some(7),
                ));
                let deadline = Instant::now() + Duration::from_secs(3);
                while !fixture.calls.borrow().iter().any(|m| m == "Start") {
                    assert!(Instant::now() < deadline);
                    poll_fn(|cx| {
                        assert!(pending.as_mut().poll(cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    glib::timeout_future(Duration::from_millis(5)).await;
                }
                assert_eq!(owner.borrow().phase(), Phase::Starting);
                drop(pending);
                assert_eq!(owner.borrow().phase(), Phase::Closing);
                assert!(matches!(
                    owner.borrow_mut().begin(7, Instant::now()),
                    Err(crate::portal_owner::Error::Busy)
                ));
                idle(&owner).await;
                let (name, path, _) = fixture.last.borrow().clone().unwrap();
                fixture.absent(&name).await;
                response(
                    fixture.server.connection().unwrap(),
                    &name,
                    &path,
                    &(0u32, Dict::new()).to_variant(),
                );
                fixture.mode.set(Mode::Success);
                let mut next =
                    Attempt::select(owner.clone(), 8, &address, "wayland:fixture", || Some(8))
                        .await
                        .unwrap();
                assert!(next.check(Some(8)).is_ok());
                drop(next);
                idle(&owner).await;
                fixture_terminal(fixture).await;
            });
        })
        .unwrap();
}

#[test]
fn unpolled_connection_future_releases_without_native_work() {
    let completed = Rc::new(Cell::new(0));
    let cb = completed.clone();
    let pending = PrivateBus::connect_tracked("unix:path=/unused", move |result| {
        assert_eq!(result, Ok(()));
        cb.set(cb.get() + 1);
    });
    assert_eq!(completed.get(), 0);
    drop(pending);
    assert_eq!(completed.get(), 1);
}

#[test]
#[ignore = "requires owned Unix socket and GLib context on disposable guest"]
fn isolated_attempt_stalled_authentication_cancellation() {
    use crate::{
        portal_attempt::Attempt,
        portal_owner::{Owner, Phase},
    };
    use std::{io::Read, os::unix::net::UnixListener};
    let address = std::env::var("WBG_PORTAL_TEST_BUS").unwrap();
    let path = std::path::Path::new(address.strip_prefix("unix:path=").unwrap())
        .with_file_name("stalled-authentication");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stalled = format!("unix:path={}", path.display());
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| {
            context.block_on(async {
                let owner = Rc::new(RefCell::new(Owner::new().unwrap()));
                let mut pending = Box::pin(Attempt::select(
                    owner.clone(),
                    7,
                    &stalled,
                    "wayland:fixture",
                    || Some(7),
                ));
                let deadline = Instant::now() + Duration::from_secs(3);
                let mut peer = loop {
                    assert!(Instant::now() < deadline);
                    poll_fn(|cx| {
                        assert!(pending.as_mut().poll(cx).is_pending());
                        Poll::Ready(())
                    })
                    .await;
                    match listener.accept() {
                        Ok((peer, _)) => break peer,
                        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock),
                    }
                    glib::timeout_future(Duration::from_millis(5)).await;
                };
                assert_eq!(owner.borrow().phase(), Phase::Connecting);
                drop(pending);
                assert_eq!(owner.borrow().phase(), Phase::Closing);
                assert!(matches!(
                    owner.borrow_mut().begin(8, Instant::now()),
                    Err(crate::portal_owner::Error::Busy)
                ));
                idle(&owner).await;
                peer.set_nonblocking(true).unwrap();
                let mut buffer = [0u8; 512];
                let mut bytes = 0;
                loop {
                    assert!(Instant::now() < deadline);
                    match peer.read(&mut buffer) {
                        Ok(0) => break,
                        Ok(n) => {
                            bytes += n;
                            assert!(bytes < 4096);
                        }
                        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock),
                    }
                    glib::timeout_future(Duration::from_millis(5)).await;
                }
            });
        })
        .unwrap();
    drop(listener);
    std::fs::remove_file(path).unwrap();
}

#[path = "portal_remote_tests.rs"]
mod remote;
