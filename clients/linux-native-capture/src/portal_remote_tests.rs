#[allow(
    clippy::wildcard_imports,
    reason = "companion fixture uses the parent test scope"
)]
use super::*;
use std::{io::Read, os::unix::net::UnixStream};

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
enum RemoteMode {
    #[default]
    Ready,
    Refused,
    Missing,
    Extra,
    WrongIndex,
    Closed,
    PendingReply,
    PendingHandshake,
}

#[derive(Default)]
pub(super) struct RemoteControl {
    mode: Cell<RemoteMode>,
    pending: RefCell<Option<gio::DBusMethodInvocation>>,
    peers: RefCell<Vec<UnixStream>>,
}

impl RemoteControl {
    pub(super) fn reply(
        &self,
        parameters: &glib::Variant,
        session: &str,
        invocation: gio::DBusMethodInvocation,
    ) {
        let (target, opts) = parameters.get::<(ObjectPath, Dict)>().unwrap();
        assert_eq!(target.as_str(), session);
        assert!(opts.is_empty());
        match self.mode.get() {
            RemoteMode::Refused => {
                invocation.return_dbus_error("org.freedesktop.portal.Error.NotAllowed", "refused");
            }
            RemoteMode::PendingReply => {
                assert!(self.pending.borrow_mut().replace(invocation).is_none());
            }
            RemoteMode::Missing => {
                invocation.return_value(Some(&(glib::variant::Handle(0),).to_variant()));
            }
            mode => {
                let descriptors =
                    if matches!(mode, RemoteMode::Closed | RemoteMode::PendingHandshake) {
                        let (client, peer) = UnixStream::pair().unwrap();
                        if mode == RemoteMode::PendingHandshake {
                            peer.set_nonblocking(true).unwrap();
                            self.peers.borrow_mut().push(peer);
                        }
                        gio::UnixFDList::from_array([client])
                    } else {
                        let path = std::env::var_os("WBG_PORTAL_PIPEWIRE_SOCKET").unwrap();
                        let remote = UnixStream::connect(&path).unwrap();
                        let descriptors = gio::UnixFDList::from_array([remote]);
                        if mode == RemoteMode::Extra {
                            descriptors
                                .append(UnixStream::connect(path).unwrap())
                                .unwrap();
                        }
                        descriptors
                    };
                let index = i32::from(mode == RemoteMode::WrongIndex);
                invocation.return_value_with_unix_fd_list(
                    Some(&(glib::variant::Handle(index),).to_variant()),
                    Some(&descriptors),
                );
            }
        }
    }

    fn late_reply(&self) {
        if let Some(invocation) = self.pending.borrow_mut().take() {
            let (client, peer) = UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            self.peers.borrow_mut().push(peer);
            invocation.return_value_with_unix_fd_list(
                Some(&(glib::variant::Handle(0),).to_variant()),
                Some(&gio::UnixFDList::from_array([client])),
            );
        }
    }

    async fn peers_closed(&self) {
        let deadline = Instant::now() + Duration::from_secs(2);
        let peers = self.peers.take();
        for mut peer in peers {
            let mut bytes = 0;
            loop {
                assert!(Instant::now() < deadline, "remote FD cleanup deadline");
                let mut buffer = [0; 1024];
                match peer.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        bytes += n;
                        assert!(bytes < 65536);
                    }
                    Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock),
                }
                glib::timeout_future(Duration::from_millis(5)).await;
            }
        }
    }
}

async fn refuse_case(fixture: &Fixture, address: &str, mode: RemoteMode, expire: bool) {
    fixture.remote.mode.set(mode);
    fixture.calls.borrow_mut().clear();
    let bus = PrivateBus::connect(address).await.unwrap();
    let name = bus.connection().unwrap().unique_name().unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut entered = None;
    let mut guard = || {
        assert!(
            Instant::now() < deadline,
            "remote refusal campaign deadline"
        );
        if fixture
            .calls
            .borrow()
            .iter()
            .any(|c| c == "OpenPipeWireRemote")
        {
            let start = entered.get_or_insert_with(Instant::now);
            if start.elapsed() >= Duration::from_millis(50) {
                return Err(if expire {
                    Failure::Expired
                } else {
                    Failure::Cancelled
                });
            }
        }
        Ok(())
    };
    let mut started = false;
    let result = PortalSession::select(bus, "wayland:fixture", &mut guard, &mut |event| {
        if matches!(event, Event::Started(_)) {
            started = true;
        }
        Ok(())
    })
    .await;
    assert!(!started);
    let error = result.err().expect("hostile remote accepted");
    match mode {
        RemoteMode::Refused => assert_eq!(error, Failure::Request),
        RemoteMode::Missing | RemoteMode::Extra | RemoteMode::WrongIndex => {
            assert_eq!(error, Failure::Protocol);
        }
        RemoteMode::Closed => assert!(matches!(error, Failure::Connect | Failure::Revoked)),
        RemoteMode::PendingReply | RemoteMode::PendingHandshake => assert_eq!(
            error,
            if expire {
                Failure::Expired
            } else {
                Failure::Cancelled
            }
        ),
        RemoteMode::Ready => panic!("not a refusal case"),
    }
    fixture.absent(&name).await;
    fixture.remote.late_reply();
    fixture.remote.peers_closed().await;
    // A late descriptor must not revive the old operation or poison replacement.
    fixture.remote.mode.set(RemoteMode::Ready);
    let next = PrivateBus::connect(address).await.unwrap();
    let next_name = next.connection().unwrap().unique_name().unwrap();
    let next_deadline = Instant::now() + Duration::from_secs(3);
    let selected = PortalSession::select(
        next,
        "wayland:fixture",
        &mut || {
            assert!(Instant::now() < next_deadline);
            Ok(())
        },
        &mut |_| Ok(()),
    )
    .await
    .unwrap();
    assert!(selected.check().is_ok());
    drop(selected);
    fixture.absent(&next_name).await;
}

#[test]
#[ignore = "requires private mock portal and PipeWire daemon; real FD refusal and cleanup"]
fn isolated_remote_refusal_and_cancellation() {
    let address = std::env::var("WBG_PORTAL_TEST_BUS").unwrap();
    let context = glib::MainContext::new();
    context
        .with_thread_default(|| {
            context.block_on(async {
                let fixture = Fixture::new(&address).await;
                for mode in [
                    RemoteMode::Refused,
                    RemoteMode::Missing,
                    RemoteMode::Extra,
                    RemoteMode::WrongIndex,
                    RemoteMode::Closed,
                    RemoteMode::PendingReply,
                    RemoteMode::PendingHandshake,
                ] {
                    refuse_case(&fixture, &address, mode, false).await;
                }
                for mode in [RemoteMode::PendingReply, RemoteMode::PendingHandshake] {
                    refuse_case(&fixture, &address, mode, true).await;
                }
                fixture_terminal(fixture).await;
            });
        })
        .unwrap();
}

#[test]
#[ignore = "requires private mock portal and PipeWire daemon; dropped handoff future cleanup"]
fn isolated_remote_future_drop() {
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
                for mode in [RemoteMode::PendingReply, RemoteMode::PendingHandshake] {
                    fixture.remote.mode.set(mode);
                    fixture.calls.borrow_mut().clear();
                    let owner = Rc::new(RefCell::new(Owner::new().unwrap()));
                    let mut pending = Box::pin(Attempt::select(
                        owner.clone(),
                        7,
                        &address,
                        "wayland:fixture",
                        || Some(7),
                    ));
                    let deadline = Instant::now() + Duration::from_secs(3);
                    loop {
                        assert!(Instant::now() < deadline);
                        poll_fn(|cx| {
                            assert!(pending.as_mut().poll(cx).is_pending());
                            Poll::Ready(())
                        })
                        .await;
                        if fixture
                            .calls
                            .borrow()
                            .iter()
                            .any(|m| m == "OpenPipeWireRemote")
                            && (mode == RemoteMode::PendingReply
                                || !fixture.remote.peers.borrow().is_empty())
                        {
                            // Drive the returned descriptor into the opening monitor before drop.
                            for _ in 0..3 {
                                glib::timeout_future(Duration::from_millis(5)).await;
                                poll_fn(|cx| {
                                    assert!(pending.as_mut().poll(cx).is_pending());
                                    Poll::Ready(())
                                })
                                .await;
                            }
                            break;
                        }
                        glib::timeout_future(Duration::from_millis(5)).await;
                    }
                    drop(pending);
                    assert_eq!(owner.borrow().phase(), Phase::Closing);
                    assert!(matches!(
                        owner.borrow_mut().begin(8, Instant::now()),
                        Err(crate::portal_owner::Error::Busy)
                    ));
                    idle(&owner).await;
                    let (name, _, _) = fixture.last.borrow().clone().unwrap();
                    fixture.absent(&name).await;
                    fixture.remote.late_reply();
                    fixture.remote.peers_closed().await;
                    fixture.remote.mode.set(RemoteMode::Ready);
                    let mut next =
                        Attempt::select(owner.clone(), 8, &address, "wayland:fixture", || Some(8))
                            .await
                            .unwrap();
                    assert!(next.check(Some(8)).is_ok());
                    drop(next);
                    idle(&owner).await;
                }
                fixture_terminal(fixture).await;
            });
        })
        .unwrap();
}
