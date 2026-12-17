//! `ScreenCast` protocol for one private connection and one selection attempt.
//! Requests are bound to a unique portal owner, not a replaceable bus name.
//! Frames reach only a scoped local callback; descriptors and restore tokens stay private.
use crate::portal_capture::Capture;
use crate::portal_frame::Frame;
use crate::portal_owner::Event;
use crate::portal_transport::{Failure, PrivateBus};
use gio::prelude::*;
use glib::variant::{ObjectPath, ToVariant};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    future::{Future, poll_fn},
    rc::Rc,
    task::Poll,
    time::Duration,
};

const DESKTOP: &str = "org.freedesktop.portal.Desktop";
const ROOT: &str = "/org/freedesktop/portal/desktop";
const SCREENCAST: &str = "org.freedesktop.portal.ScreenCast";
const RESPONSE_LIMIT: usize = 16 * 1024;
type Dict = HashMap<String, glib::Variant>;

pub(crate) struct PortalSession {
    // Disconnect the scoped media remote before closing its portal connection.
    monitor: RefCell<Option<Capture>>,
    // Drop subscriptions before the private bus, including on failed setup.
    subscriptions: Vec<gio::SignalSubscription>,
    bus: PrivateBus,
    owner: String,
    session: ObjectPath,
    revoked: Rc<Cell<bool>>,
}

// Poll the original caller guard even if a method reply or response never comes.
// The guard supplies the original deadline/context; no timeout is renewed here.
/// Awaits native work while repeatedly checking the original caller guard.
///
/// # Errors
/// Returns the caller's refusal without renewing its deadline or context.
pub async fn checked<F: Future>(
    future: F,
    check: &mut impl FnMut() -> Result<(), Failure>,
) -> Result<F::Output, Failure> {
    let mut future = Box::pin(future);
    loop {
        check()?;
        let mut tick = Box::pin(glib::timeout_future(Duration::from_millis(10)));
        let value = poll_fn(|cx| {
            if let Poll::Ready(value) = future.as_mut().poll(cx) {
                return Poll::Ready(Some(value));
            }
            if tick.as_mut().poll(cx).is_ready() {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        })
        .await;
        check()?;
        if let Some(value) = value {
            return Ok(value);
        }
    }
}

fn options(token: &str) -> Dict {
    HashMap::from([("handle_token".into(), token.to_variant())])
}

fn decode_response(value: &glib::Variant) -> Result<Dict, Failure> {
    if value.size() > RESPONSE_LIMIT || value.type_().as_str() != "(ua{sv})" {
        return Err(Failure::Protocol);
    }
    let (code, values) = value.get::<(u32, Dict)>().ok_or(Failure::Protocol)?;
    // Duplicate keys must not disappear during HashMap decoding.
    if values.len() > 32 || value.child_value(1).n_children() != values.len() {
        return Err(Failure::Protocol);
    }
    match code {
        0 => Ok(values),
        1 => Err(Failure::Cancelled),
        2 => Err(Failure::Request),
        _ => Err(Failure::Protocol),
    }
}

async fn name_owner(
    connection: &gio::DBusConnection,
    check: &mut impl FnMut() -> Result<(), Failure>,
) -> Result<String, Failure> {
    let reply = checked(
        connection.call_future(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetNameOwner",
            Some(&(DESKTOP,).to_variant()),
            None,
            gio::DBusCallFlags::NO_AUTO_START,
            60000,
        ),
        check,
    )
    .await?
    .map_err(|_| Failure::Request)?;
    if reply.size() > 512 {
        return Err(Failure::Protocol);
    }
    let (owner,) = reply.get::<(String,)>().ok_or(Failure::Protocol)?;
    if !owner.starts_with(':') || owner.len() > 255 {
        return Err(Failure::Protocol);
    }
    Ok(owner)
}

impl PortalSession {
    pub(crate) async fn select(
        bus: PrivateBus,
        parent: &str,
        caller: &mut impl FnMut() -> Result<(), Failure>,
        stage: &mut impl FnMut(Event) -> Result<(), Failure>,
    ) -> Result<Self, Failure> {
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let mut bounded = || {
            caller()?;
            if std::time::Instant::now() >= deadline {
                Err(Failure::Expired)
            } else {
                Ok(())
            }
        };
        let check = &mut bounded;
        check()?;
        // The UI must supply its exported, currently bound native window handle.
        if parent.len() > 512
            || !parent.split_once(':').is_some_and(|(kind, value)| {
                matches!(kind, "wayland" | "x11")
                    && !value.is_empty()
                    && value.bytes().all(|b| b.is_ascii_graphic())
            })
        {
            return Err(Failure::Protocol);
        }
        let portal = Self::bind(bus, check).await?;
        let mut create = options("wbg_create");
        create.insert("session_handle_token".into(), "wbg_session".to_variant());
        let created = portal
            .request(
                "CreateSession",
                "wbg_create",
                &(create,).to_variant(),
                check,
            )
            .await?;
        let session = created
            .get("session_handle")
            .and_then(glib::Variant::get::<String>)
            .ok_or(Failure::Protocol)?;
        if session != portal.session.as_str() {
            return Err(Failure::Protocol);
        }
        stage(Event::SessionCreated)?;
        let mut sources = options("wbg_sources");
        sources.insert("types".into(), 3u32.to_variant()); // Monitor or window, no virtual source.
        sources.insert("multiple".into(), false.to_variant());
        sources.insert("persist_mode".into(), 0u32.to_variant());
        portal
            .request(
                "SelectSources",
                "wbg_sources",
                &(&portal.session, sources).to_variant(),
                check,
            )
            .await?;
        stage(Event::SourcesSelected)?;
        let started = portal
            .request(
                "Start",
                "wbg_start",
                &(&portal.session, parent, options("wbg_start")).to_variant(),
                check,
            )
            .await?;
        let streams = started.get("streams").ok_or(Failure::Protocol)?;
        if streams.type_().as_str() != "a(ua{sv})" || streams.n_children() != 1 {
            return Err(Failure::Protocol);
        }
        // Keep the selected node and its portal-granted remote inside this adapter.
        let stream = streams.child_value(0);
        let (node, properties) = stream.get::<(u32, Dict)>().ok_or(Failure::Protocol)?;
        if node == 0
            || properties.len() > 32
            || stream.child_value(1).n_children() != properties.len()
        {
            return Err(Failure::Protocol);
        }
        let monitor = portal.open_remote(node, check).await?;
        *portal.monitor.borrow_mut() = Some(monitor);
        check()?;
        portal.check()?;
        stage(Event::Started(1))?;
        Ok(portal)
    }

    async fn open_remote(
        &self,
        node: u32,
        caller: &mut impl FnMut() -> Result<(), Failure>,
    ) -> Result<Capture, Failure> {
        let mut guard = || {
            caller()?;
            self.check()
        };
        let connection = self.bus.connection()?;
        let (reply, descriptors) = checked(
            connection.call_with_unix_fd_list_future(
                Some(&self.owner),
                ROOT,
                SCREENCAST,
                "OpenPipeWireRemote",
                Some(&(&self.session, Dict::new()).to_variant()),
                None,
                gio::DBusCallFlags::NO_AUTO_START,
                60000,
                None::<&gio::UnixFDList>,
            ),
            &mut guard,
        )
        .await?
        .map_err(|_| Failure::Request)?;
        let fd = remote_descriptor(&reply, descriptors)?;
        let mut monitor = Capture::connect(fd, node).map_err(|_| Failure::Connect)?;
        while {
            monitor
                .poll(&mut || guard().is_ok(), |_| {})
                .map_err(|_| Failure::Revoked)?;
            !monitor.ready()
        } {
            checked(glib::timeout_future(Duration::from_millis(5)), &mut guard).await?;
        }
        Ok(monitor)
    }

    async fn bind(
        bus: PrivateBus,
        check: &mut impl FnMut() -> Result<(), Failure>,
    ) -> Result<Self, Failure> {
        let connection = bus.connection()?;
        // A running portal need not have an activation service file. Bind it
        // directly; activate only when the initial owner lookup is refused.
        // The subscription and second owner lookup below still fence replacement.
        let owner = match name_owner(connection, check).await {
            Ok(owner) => owner,
            Err(Failure::Request) => {
                let activation = checked(
                    connection.call_future(
                        Some("org.freedesktop.DBus"),
                        "/org/freedesktop/DBus",
                        "org.freedesktop.DBus",
                        "StartServiceByName",
                        Some(&(DESKTOP, 0u32).to_variant()),
                        None,
                        gio::DBusCallFlags::NO_AUTO_START,
                        60000,
                    ),
                    check,
                )
                .await?
                .map_err(|_| Failure::Request)?;
                if !matches!(activation.get::<(u32,)>(), Some((1 | 2,))) {
                    return Err(Failure::Protocol);
                }
                name_owner(connection, check).await?
            }
            Err(error) => return Err(error),
        };
        let sender = connection.unique_name().ok_or(Failure::Connect)?;
        let sender = sender
            .strip_prefix(':')
            .ok_or(Failure::Protocol)?
            .replace('.', "_");
        let session = ObjectPath::try_from(format!("{ROOT}/session/{sender}/wbg_session"))
            .map_err(|_| Failure::Protocol)?;
        let revoked = Rc::new(Cell::new(false));
        let changed = revoked.clone();
        let owner_watch = connection.subscribe_to_signal(
            Some("org.freedesktop.DBus"),
            Some("org.freedesktop.DBus"),
            Some("NameOwnerChanged"),
            Some("/org/freedesktop/DBus"),
            Some(DESKTOP),
            gio::DBusSignalFlags::NONE,
            move |_| changed.set(true),
        );
        let changed = revoked.clone();
        let closed_watch = connection.subscribe_to_signal(
            Some(&owner),
            Some("org.freedesktop.portal.Session"),
            Some("Closed"),
            Some(session.as_str()),
            None,
            gio::DBusSignalFlags::NONE,
            move |_| changed.set(true),
        );
        // Fence the lookup/subscription race. Requests target only this unique owner.
        if name_owner(connection, check).await? != owner || revoked.get() {
            return Err(Failure::Revoked);
        }
        Ok(Self {
            monitor: RefCell::new(None),
            subscriptions: vec![owner_watch, closed_watch],
            bus,
            owner,
            session,
            revoked,
        })
    }

    pub(crate) fn check(&self) -> Result<(), Failure> {
        self.check_bus()?;
        if self.monitor.borrow().is_some() {
            self.poll_frame(&mut || Ok(()), |_| {})?;
        }
        Ok(())
    }

    pub(crate) fn poll_frame(
        &self,
        caller: &mut impl FnMut() -> Result<(), Failure>,
        publish: impl FnMut(Frame<'_>),
    ) -> Result<bool, Failure> {
        let mut guard = || caller().and_then(|()| self.check_bus()).is_ok();
        self.monitor
            .borrow_mut()
            .as_mut()
            .ok_or(Failure::Revoked)?
            .poll(&mut guard, publish)
            .map_err(|_| Failure::Revoked)
    }

    fn check_bus(&self) -> Result<(), Failure> {
        if self.revoked.get() || self.bus.connection()?.is_closed() {
            Err(Failure::Revoked)
        } else {
            Ok(())
        }
    }

    async fn request(
        &self,
        method: &str,
        token: &str,
        parameters: &glib::Variant,
        guard: &mut impl FnMut() -> Result<(), Failure>,
    ) -> Result<Dict, Failure> {
        let connection = self.bus.connection()?;
        let sender = connection.unique_name().ok_or(Failure::Connect)?;
        let sender = sender
            .strip_prefix(':')
            .ok_or(Failure::Protocol)?
            .replace('.', "_");
        let path = format!("{ROOT}/request/{sender}/{token}");
        // One bounded response slot; a duplicate response is sticky refusal.
        let response = Rc::new(RefCell::new(None));
        let slot = response.clone();
        let _subscription = connection.subscribe_to_signal(
            Some(&self.owner),
            Some("org.freedesktop.portal.Request"),
            Some("Response"),
            Some(&path),
            None,
            gio::DBusSignalFlags::NONE,
            move |signal| {
                let mut slot = slot.borrow_mut();
                if slot.is_some() {
                    *slot = Some(Err(Failure::Protocol));
                } else {
                    *slot = Some(decode_response(signal.parameters));
                }
            },
        );
        let mut check = || {
            guard()?;
            self.check()
        };
        let reply = checked(
            connection.call_future(
                Some(&self.owner),
                ROOT,
                SCREENCAST,
                method,
                Some(parameters),
                None,
                gio::DBusCallFlags::NO_AUTO_START,
                60000,
            ),
            &mut check,
        )
        .await?
        .map_err(|_| Failure::Request)?;
        if reply.size() > 512
            || reply
                .get::<(ObjectPath,)>()
                .is_none_or(|(returned,)| returned.as_str() != path)
        {
            return Err(Failure::Protocol);
        }
        loop {
            check()?;
            if let Some(value) = response.borrow_mut().take() {
                return value;
            }
            checked(glib::timeout_future(Duration::from_millis(5)), &mut check).await?;
        }
    }

    pub(crate) fn close(self, done: impl FnOnce(Result<(), Failure>) + 'static) {
        let Self {
            monitor,
            subscriptions,
            bus,
            ..
        } = self;
        drop(monitor);
        drop(subscriptions);
        bus.close(done);
    }
}

fn remote_descriptor(
    reply: &glib::Variant,
    descriptors: Option<gio::UnixFDList>,
) -> Result<std::os::fd::OwnedFd, Failure> {
    if reply.type_().as_str() != "(h)" || reply.size() > 16 {
        return Err(Failure::Protocol);
    }
    let (handle,) = reply
        .get::<(glib::variant::Handle,)>()
        .ok_or(Failure::Protocol)?;
    let descriptors = descriptors.ok_or(Failure::Protocol)?;
    if handle.0 != 0 || descriptors.length() != 1 {
        return Err(Failure::Protocol);
    }
    descriptors.get(handle.0).map_err(|_| Failure::Protocol)
}

#[cfg(any(test, feature = "test-fixtures"))]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "UI fixtures retain companion helpers exercised by crate tests"
    )
)]
#[path = "portal_protocol_tests.rs"]
pub(crate) mod tests;
