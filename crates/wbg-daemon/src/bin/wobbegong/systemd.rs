use std::env;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

pub fn notify_ready(status: &str) -> std::io::Result<()> {
    let Some(endpoint) = env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let address = match endpoint.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(endpoint)?,
    };
    let notification = format!("READY=1\nSTATUS={status}");
    UnixDatagram::unbound()?
        .send_to_addr(notification.as_bytes(), &address)
        .map(|_| ())
}
