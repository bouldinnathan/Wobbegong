//! Private connection lifetime for the `ScreenCast` adapter, currently test-only.
//! All operations and destruction belong to the owning `GLib` main context.
//! Never use `bus_get`: a shared connection cannot be revoked by one attempt.
use gio::prelude::*;
use std::{
    cell::RefCell,
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Connect,
    Busy,
    Close,
    Protocol,
    Request,
    Cancelled,
    Expired,
    Revoked,
}

type Cleanup = Box<dyn FnOnce(Result<(), Failure>)>;

// An unpolled opening future has not started native work. Once opening starts,
// only its completion callback or the connection close callback owns cleanup.
struct Unstarted(Option<Cleanup>);
impl Drop for Unstarted {
    fn drop(&mut self) {
        if let Some(done) = self.0.take() {
            done(Ok(()));
        }
    }
}

struct PendingConnect(gio::Cancellable);
impl Drop for PendingConnect {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub(crate) struct PrivateBus {
    connection: Option<gio::DBusConnection>,
    cleanup: Option<Cleanup>,
    _main_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl PrivateBus {
    pub(crate) fn connection(&self) -> Result<&gio::DBusConnection, Failure> {
        self.connection.as_ref().ok_or(Failure::Close)
    }

    // Address must come from the admitted desktop context, never caller content.
    // The adapter owns the original selection deadline while awaiting this future.
    #[cfg(any(test, feature = "test-fixtures"))]
    pub(crate) async fn connect(address: &str) -> Result<Self, Failure> {
        Self::connect_tracked(address, |_| {}).await
    }

    pub(crate) fn connect_tracked(
        address: &str,
        done: impl FnOnce(Result<(), Failure>) + 'static,
    ) -> impl std::future::Future<Output = Result<Self, Failure>> + '_ {
        let mut unstarted = Unstarted(Some(Box::new(done)));
        async move {
            let result = Rc::new(RefCell::new(None));
            let slot = result.clone();
            let pending = PendingConnect(gio::Cancellable::new());
            let cleanup = unstarted.0.take();
            gio::DBusConnection::for_address(
                address,
                gio::DBusConnectionFlags::AUTHENTICATION_CLIENT
                    | gio::DBusConnectionFlags::MESSAGE_BUS_CONNECTION,
                None,
                Some(&pending.0),
                move |opened| {
                    let opened = if let Ok(connection) = opened {
                        connection.set_exit_on_close(false);
                        let valid = connection.unique_name().is_some() && !connection.is_closed();
                        let transport = Self {
                            connection: Some(connection),
                            cleanup,
                            _main_thread: std::marker::PhantomData,
                        };
                        if valid {
                            Ok(transport)
                        } else {
                            Err(Failure::Connect)
                        }
                    } else {
                        // Opening finished without a connection; cancellation alone
                        // was not enough to release the caller's slot.
                        if let Some(done) = cleanup {
                            done(Ok(()));
                        }
                        Err(Failure::Connect)
                    };
                    *slot.borrow_mut() = Some(opened);
                },
            );
            loop {
                if let Some(opened) = result.borrow_mut().take() {
                    return opened;
                }
                glib::timeout_future(Duration::from_millis(5)).await;
            }
        }
    }

    // Unlike close_future, dropping the caller's waiting future cannot cancel
    // this close. The callback owns the connection until close_finish runs.
    // Only Ok is a local transport cleanup witness; the bus processes disconnect
    // asynchronously. Portal response/session signals are still separately bound.
    pub(crate) fn close(mut self, done: impl FnOnce(Result<(), Failure>) + 'static) {
        let cleanup = self.cleanup.take();
        if let Some(connection) = self.connection.take() {
            close_connection(&connection, move |result| {
                if let Some(cleanup) = cleanup {
                    cleanup(result);
                }
                done(result);
            });
        } else {
            if let Some(cleanup) = cleanup {
                cleanup(Err(Failure::Close));
            }
            done(Err(Failure::Close));
        }
    }
}

fn close_connection(
    connection: &gio::DBusConnection,
    done: impl FnOnce(Result<(), Failure>) + 'static,
) {
    if connection.is_closed() {
        done(Ok(()));
        return;
    }
    let witness = connection.clone();
    connection.close(None::<&gio::Cancellable>, move |result| {
        let closed = witness.is_closed();
        #[cfg(test)]
        eprintln!(
            "WBG_CLOSE_DIAG finish-ok={} closed={closed}",
            result.is_ok()
        );
        if closed {
            done(Ok(()));
        } else if result.is_err() {
            done(Err(Failure::Close));
        } else {
            // GIO may finish closing the stream before its worker publishes
            // the connection's closed flag. Retain the connection and cleanup
            // observer until both witnesses exist. This cleanup-only bound
            // never extends selection authority or makes the owner reusable.
            let deadline = Instant::now() + Duration::from_secs(2);
            glib::MainContext::ref_thread_default().spawn_local(async move {
                while !witness.is_closed() && Instant::now() < deadline {
                    glib::timeout_future(Duration::from_millis(5)).await;
                }
                done(if witness.is_closed() {
                    Ok(())
                } else {
                    Err(Failure::Close)
                });
            });
        }
    });
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            let cleanup = self.cleanup.take();
            close_connection(&connection, move |result| {
                if let Some(done) = cleanup {
                    done(result);
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use glib::variant::ToVariant;
    use std::{cell::Cell, rc::Rc, time::Duration};

    async fn has_owner(observer: &gio::DBusConnection, name: &str) -> bool {
        observer
            .call_future(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                Some(&(name,).to_variant()),
                None,
                gio::DBusCallFlags::NO_AUTO_START,
                1000,
            )
            .await
            .unwrap()
            .get::<(bool,)>()
            .unwrap()
            .0
    }

    async fn disconnected(observer: &gio::DBusConnection, name: &str) {
        let end = std::time::Instant::now() + Duration::from_secs(3);
        while has_owner(observer, name).await {
            assert!(std::time::Instant::now() < end, "disconnect deadline");
            glib::timeout_future(Duration::from_millis(5)).await;
        }
    }

    #[test]
    #[ignore = "requires an explicitly owned isolated D-Bus daemon"]
    fn private_bus_close_drop_and_unrelated_connection_survival() {
        let address = std::env::var("WBG_PORTAL_TEST_BUS").expect("isolated bus address");
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                context.block_on(async {
                    let observer = PrivateBus::connect(&address).await.unwrap();
                    let observer_connection = observer.connection.as_ref().unwrap();
                    let observer_name = observer_connection.unique_name().unwrap();
                    let first = PrivateBus::connect(&address).await.unwrap();
                    let first_name = first.connection.as_ref().unwrap().unique_name().unwrap();
                    assert_ne!(first_name, observer_name);
                    assert!(has_owner(observer_connection, &first_name).await);
                    let completed = Rc::new(Cell::new(None));
                    let callback = completed.clone();
                    first.close(move |result| callback.set(Some(result)));
                    let end = std::time::Instant::now() + Duration::from_secs(3);
                    while completed.get().is_none() {
                        assert!(std::time::Instant::now() < end, "close callback deadline");
                        glib::timeout_future(Duration::from_millis(5)).await;
                    }
                    assert_eq!(completed.get(), Some(Ok(())));
                    disconnected(observer_connection, &first_name).await;
                    assert!(has_owner(observer_connection, &observer_name).await);
                    let second = PrivateBus::connect(&address).await.unwrap();
                    let second_name = second.connection.as_ref().unwrap().unique_name().unwrap();
                    drop(second);
                    disconnected(observer_connection, &second_name).await;
                    assert!(has_owner(observer_connection, &observer_name).await);
                    assert!(
                        PrivateBus::connect("unix:path=/nonexistent-wbg-test-bus")
                            .await
                            .is_err()
                    );
                    let complete = Rc::new(Cell::new(None));
                    let callback = complete.clone();
                    observer.close(move |result| callback.set(Some(result)));
                    let end = std::time::Instant::now() + Duration::from_secs(3);
                    while complete.get().is_none() {
                        assert!(std::time::Instant::now() < end, "observer cleanup deadline");
                        glib::timeout_future(Duration::from_millis(5)).await;
                    }
                    assert_eq!(complete.get(), Some(Ok(())));
                });
            })
            .unwrap();
    }
}
