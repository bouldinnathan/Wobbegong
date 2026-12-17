//! One native synthetic notice; every action still requires core authorization.
#![forbid(unsafe_code)]
use futures_lite::StreamExt;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

const MESSAGE_QUEUE_CAPACITY: std::num::NonZeroUsize = std::num::NonZeroUsize::new(8).unwrap();

const NAME: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";

struct Notice {
    id: Option<u32>,
    deadline: Instant,
}

impl Notice {
    fn live(&mut self, owner_current: bool, stopped: bool, now: Instant) -> bool {
        if !owner_current || stopped || now >= self.deadline {
            self.id = None;
        }
        self.id.is_some()
    }

    fn action(&mut self, id: u32, key: &str, current: bool, stopped: bool, now: Instant) -> bool {
        if !self.live(current, stopped, now) || self.id != Some(id) || key != "default" {
            return false;
        }
        self.id = None;
        true
    }

    fn closed(&mut self, id: u32) -> bool {
        if self.id != Some(id) {
            return false;
        }
        self.id = None;
        true
    }
}

async fn receive(
    proxy: &zbus::Proxy<'_>,
    bus: &zbus::fdo::DBusProxy<'_>,
    owner: &str,
    stop: &AtomicBool,
    posted: impl FnOnce(),
) -> zbus::Result<Option<Instant>> {
    let mut signals = proxy.receive_all_signals().await?;
    if stop.load(Ordering::Acquire) {
        return Ok(None);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let hints: HashMap<&str, zbus::wire::Variant<'_>> = HashMap::new();
    let id: u32 = proxy.call("Notify", &(
        "Wobbegong synthetic candidate", 0_u32, "",
        "Wobbegong synthetic navigation",
        "Open a pending synthetic inbox action. Unlock and authorization are still required.",
        vec!["default", "Open synthetic inbox"], hints, 30_000_i32,
    )).await?;
    if id == 0 {
        return Err(zbus::Error::Failure(
            "Invalid notification identifier".into(),
        ));
    }
    let mut notice = Notice {
        id: Some(id),
        deadline,
    };
    posted();
    let mut clicked = false;
    let mut withdrawn = false;
    while notice.live(true, stop.load(Ordering::Acquire), Instant::now()) {
        let message = futures_lite::future::race(async { signals.next().await.map(Some) }, async {
            async_io::Timer::after(Duration::from_millis(200)).await;
            Some(None)
        })
        .await;
        let current = bus
            .get_name_owner(NAME.try_into()?)
            .await
            .is_ok_and(|name| name.as_str() == owner);
        if !notice.live(current, stop.load(Ordering::Acquire), Instant::now()) {
            break;
        }
        let Some(message) = message else {
            break;
        };
        let Some(message) = message else {
            continue;
        };
        match message
            .header()
            .member()
            .map(zbus::names::MemberName::as_str)
        {
            Some("ActionInvoked") => {
                if let Ok((received, key)) = message.body().deserialize::<(u32, &str)>() {
                    clicked = notice.action(
                        received,
                        key,
                        current,
                        stop.load(Ordering::Acquire),
                        Instant::now(),
                    );
                    if clicked {
                        break;
                    }
                }
            }
            Some("NotificationClosed") => {
                if let Ok((received, _)) = message.body().deserialize::<(u32, u32)>() {
                    withdrawn = notice.closed(received);
                    if withdrawn {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    // The proxy is bound to the original unique owner, even if its well-known
    // name was replaced. Never close a replacement daemon's same-numbered ID.
    if !withdrawn {
        proxy.call::<_, _, ()>("CloseNotification", &(id,)).await?;
    }
    let current = bus
        .get_name_owner(NAME.try_into()?)
        .await
        .is_ok_and(|name| name.as_str() == owner);
    Ok(
        (clicked && current && !stop.load(Ordering::Acquire) && Instant::now() < deadline)
            .then_some(deadline),
    )
}

/// Fixed errors only; a failed operation may have posted or closed a notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Unavailable,
    Retired,
    CleanupUnconfirmed,
}

/// An inert native action, retaining its original transport and expiry.
/// No profile, UI object, navigation authority or private content crosses here.
pub struct ActionReceipt {
    connection: zbus::Connection,
    owner: String,
    deadline: Instant,
    valid: bool,
}

impl ActionReceipt {
    /// Revalidate immediately before delivery and again after a worker wait,
    /// before publication. Callers must also check their window/session lifetime.
    /// A failed check is sticky; a replacement owner cannot revive this receipt.
    ///
    /// # Errors
    /// Refuses cancellation, original expiry, connection loss or owner drift.
    pub async fn check_current(&mut self, stop: &AtomicBool) -> Result<(), Failure> {
        if !self.valid || stop.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            self.valid = false;
            return Err(Failure::Retired);
        }
        let current = match zbus::fdo::DBusProxy::new(&self.connection).await {
            Ok(bus) => bus
                .get_name_owner(NAME.try_into().map_err(|_| Failure::Unavailable)?)
                .await
                .is_ok_and(|owner| owner.as_str() == self.owner),
            Err(_) => false,
        };
        if !current
            || self.connection.is_closed()
            || stop.load(Ordering::Acquire)
            || Instant::now() >= self.deadline
        {
            self.valid = false;
            return Err(Failure::Retired);
        }
        Ok(())
    }

    /// Consumes the receipt and closes its connection within one second.
    ///
    /// # Errors
    /// Reports unconfirmed transport cleanup; never claims rollback.
    pub async fn close(mut self) -> Result<(), Failure> {
        self.valid = false;
        close(self.connection).await
    }
}

async fn close(connection: zbus::Connection) -> Result<(), Failure> {
    futures_lite::future::race(
        async {
            connection
                .close()
                .await
                .map_err(|_| Failure::CleanupUnconfirmed)
        },
        async {
            async_io::Timer::after(Duration::from_secs(1)).await;
            Err(Failure::CleanupUnconfirmed)
        },
    )
    .await
}

async fn action(
    connection: &zbus::Connection,
    stop: &AtomicBool,
    posted: impl FnOnce(),
) -> zbus::Result<Option<(String, Instant)>> {
    if stop.load(Ordering::Acquire) {
        return Ok(None);
    }
    let bus = zbus::fdo::DBusProxy::new(connection).await?;
    let owner = bus.get_name_owner(NAME.try_into()?).await?;
    let proxy = zbus::Proxy::new(connection, owner.as_str(), PATH, NAME).await?;
    Ok(receive(&proxy, &bus, owner.as_str(), stop, posted)
        .await?
        .map(|deadline| (owner.to_string(), deadline)))
}

/// Posts one fixed, content-free synthetic notice and waits for an inert action.
/// `posted` runs once after a valid ID is received; it grants no authority.
/// It must return promptly. Cancellation and the original 30-second notice clock
/// apply after it returns. Transport setup is bounded to three seconds and
/// individual method calls to one second. There is no retry or fallback daemon.
///
/// # Errors
/// Returns fixed failure/cleanup categories only. Side effects may be uncertain.
pub async fn receive_action(
    stop: &AtomicBool,
    posted: impl FnOnce(),
) -> Result<Option<ActionReceipt>, Failure> {
    if stop.load(Ordering::Acquire) {
        return Ok(None);
    }
    let connect = zbus::connection::Builder::session()
        .max_queued(MESSAGE_QUEUE_CAPACITY)
        .method_timeout(Duration::from_secs(1))
        .build();
    let connection = futures_lite::future::race(
        async { connect.await.map_err(|_| Failure::Unavailable) },
        async {
            async_io::Timer::after(Duration::from_secs(3)).await;
            Err(Failure::Unavailable)
        },
    )
    .await?;
    let result = action(&connection, stop, posted).await;
    match result {
        Ok(Some((owner, deadline))) => Ok(Some(ActionReceipt {
            connection,
            owner,
            deadline,
            valid: true,
        })),
        other => {
            close(connection).await?;
            other.map(|_| None).map_err(|_| Failure::Unavailable)
        }
    }
}

#[cfg(test)]
mod tests;
