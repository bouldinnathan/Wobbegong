//! Private file-portal transport. Selection grants no read or publication authority.
#![forbid(unsafe_code)]
use futures_lite::StreamExt;
use std::{
    collections::HashMap,
    ffi::OsString,
    io::Read,
    os::unix::ffi::OsStringExt,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use zbus::wire::{OwnedObjectPath, OwnedVariant as OwnedValue, Variant as Value};

const NAME: &str = "org.freedesktop.portal.Desktop";
const REQUEST: &str = "org.freedesktop.portal.Request";

fn refused() -> zbus::Error {
    zbus::Error::Failure("File selection unavailable or retired".into())
}

fn live(stop: &AtomicBool, deadline: Instant) -> zbus::Result<()> {
    if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
        Err(refused())
    } else {
        Ok(())
    }
}

fn local_path(uri: &str) -> zbus::Result<PathBuf> {
    if uri.len() > 12_295 || !uri.is_ascii() || uri.contains(['?', '#']) {
        return Err(refused());
    }
    let raw = uri.strip_prefix("file:///").ok_or_else(refused)?;
    let mut bytes = vec![b'/'];
    let mut chars = raw.bytes();
    while let Some(byte) = chars.next() {
        let decoded = if byte == b'%' {
            let hi = char::from(chars.next().ok_or_else(refused)?)
                .to_digit(16)
                .ok_or_else(refused)?;
            let lo = char::from(chars.next().ok_or_else(refused)?)
                .to_digit(16)
                .ok_or_else(refused)?;
            u8::try_from(hi * 16 + lo).map_err(|_| refused())?
        } else {
            byte
        };
        if decoded == 0 || bytes.len() >= 4096 {
            return Err(refused());
        }
        bytes.push(decoded);
    }
    if bytes.len() == 1
        || bytes.ends_with(b"/")
        || bytes
            .split(|b| *b == b'/')
            .skip(1)
            .any(|s| s.is_empty() || s == b"." || s == b"..")
    {
        return Err(refused());
    }
    Ok(PathBuf::from(OsString::from_vec(bytes)))
}

fn selected(message: &zbus::Message) -> zbus::Result<PathBuf> {
    let body = message.body();
    if body.len() > 16_384 {
        return Err(refused());
    }
    let (code, mut values): (u32, HashMap<String, OwnedValue>) = body.deserialize()?;
    if code != 0 {
        return Err(refused());
    }
    let uris: Vec<String> = values.remove("uris").ok_or_else(refused)?.try_into()?;
    if uris.len() != 1 {
        return Err(refused());
    }
    local_path(&uris[0])
}

async fn current(bus: &zbus::fdo::DBusProxy<'_>, owner: &str) -> zbus::Result<()> {
    if bus.get_name_owner(NAME.try_into()?).await?.as_str() == owner {
        Ok(())
    } else {
        Err(refused())
    }
}

async fn interaction(
    connection: &zbus::Connection,
    bus: &zbus::fdo::DBusProxy<'_>,
    owner: &str,
    stop: &AtomicBool,
    deadline: Instant,
    parent: &str,
) -> zbus::Result<PathBuf> {
    let mut random = [0_u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    let token = format!("wbg{:032x}", u128::from_ne_bytes(random));
    let sender = connection.unique_name().ok_or_else(refused)?.as_str();
    let sender = sender
        .strip_prefix(':')
        .ok_or_else(refused)?
        .replace('.', "_");
    let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{token}");
    let request = zbus::Proxy::new(connection, owner, path.as_str(), REQUEST).await?;
    let mut signals = request.receive_signal("Response").await?;
    let portal = zbus::Proxy::new(
        connection,
        owner,
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.FileChooser",
    )
    .await?;
    live(stop, deadline)?;
    current(bus, owner).await?;
    let mut options = HashMap::from([
        ("multiple", Value::from(false)),
        ("directory", Value::from(false)),
        ("accept_label", Value::from("Select file")),
    ]);
    options.insert("handle_token", Value::from(token));
    let title = "Choose a local attachment — selection only";
    let outcome = async {
        let returned: OwnedObjectPath = portal.call("OpenFile", &(parent, title, options)).await?;
        if returned.as_str() != path {
            return Err(refused());
        }
        loop {
            live(stop, deadline)?;
            current(bus, owner).await?;
            let message =
                futures_lite::future::race(async { signals.next().await.map(Some) }, async {
                    async_io::Timer::after(Duration::from_millis(50)).await;
                    Some(None)
                })
                .await;
            live(stop, deadline)?;
            current(bus, owner).await?;
            match message {
                Some(Some(message)) => return selected(&message),
                Some(None) => {}
                None => return Err(refused()),
            }
        }
    }
    .await;
    if outcome.is_err() {
        // Close only the path derived from this private connection/token on its
        // original owner; a foreign returned handle never becomes cleanup authority.
        let _ = request.call::<_, _, ()>("Close", &()).await;
    }
    outcome
}

async fn connect(stop: &AtomicBool, deadline: Instant) -> zbus::Result<zbus::Connection> {
    live(stop, deadline)?;
    let connect = zbus::connection::Builder::session()
        .max_queued(std::num::NonZeroUsize::new(4).unwrap())
        .method_timeout(Duration::from_secs(1))
        .build();
    let connection = futures_lite::future::race(connect, async {
        async_io::Timer::after(Duration::from_secs(3)).await;
        Err(refused())
    })
    .await?;
    Ok(connection)
}

async fn retain(
    connection: &zbus::Connection,
    stop: &AtomicBool,
    deadline: Instant,
    parent: &str,
    selection: &std::sync::mpsc::SyncSender<PathBuf>,
) -> zbus::Result<()> {
    let bus = zbus::fdo::DBusProxy::new(connection).await?;
    let watcher = zbus::Proxy::new(
        connection,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    .await?;
    let mut changes = watcher
        .receive_signal_with_args("NameOwnerChanged", &[(0, NAME)])
        .await?;
    let owner = bus.get_name_owner(NAME.try_into()?).await?;
    let path = interaction(connection, &bus, owner.as_str(), stop, deadline, parent).await?;
    // A disappeared/reacquired owner is still a retired incarnation, even if
    // its unique name happens to match at the next current-owner query.
    if futures_lite::future::poll_once(changes.next())
        .await
        .is_some()
    {
        return Err(refused());
    }
    live(stop, deadline)?;
    current(&bus, owner.as_str()).await?;
    selection.try_send(path).map_err(|_| refused())?;
    loop {
        live(stop, deadline)?;
        current(&bus, owner.as_str()).await?;
        let retired = futures_lite::future::race(
            async {
                changes.next().await;
                true
            },
            async {
                async_io::Timer::after(Duration::from_millis(50)).await;
                false
            },
        )
        .await;
        if retired {
            return Err(refused());
        }
    }
}

/// Content-free transport outcome. Failure never claims that an opened dialog
/// was rolled back, or that a selected file was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Unavailable,
    CleanupUnconfirmed,
}

fn parent_valid(parent: &str) -> bool {
    parent.len() <= 4096
        && parent.is_ascii()
        && !parent
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        && (parent
            .strip_prefix("wayland:")
            .is_some_and(|s| !s.is_empty())
            || parent.strip_prefix("x11:").is_some_and(|s| {
                !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
            }))
}

/// Open one parented selection dialog, then retain the original portal owner
/// until cancellation, expiry or owner loss. Sends at most one native path.
/// This does not read the file or grant read/send authority. The caller must
/// continuously check its original model/window context and discard the path
/// on any refusal. Keep the operation slot until this future and its worker
/// are terminal; a channel message is not a terminal receipt.
///
/// # Errors
/// Returns fixed failure on invalid parent, cancellation, expiry, protocol or
/// owner loss. `CleanupUnconfirmed` takes precedence if explicit connection close
/// fails or exceeds one second. Do not log raw portal errors or selected paths.
pub async fn retain_open(
    stop: &AtomicBool,
    deadline: Instant,
    parent: &str,
    selection: &std::sync::mpsc::SyncSender<PathBuf>,
) -> Result<(), Failure> {
    if !parent_valid(parent) {
        return Err(Failure::Unavailable);
    }
    let connection = connect(stop, deadline)
        .await
        .map_err(|_| Failure::Unavailable)?;
    let outcome = retain(&connection, stop, deadline, parent, selection).await;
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
    .await?;
    outcome.map_err(|_| Failure::Unavailable)
}

#[cfg(test)]
mod tests;
