//! Own-build, no-key process-lifetime fixture. Never a renderer or native client.
#![forbid(unsafe_code)]

fn main() {
    #[cfg(target_os = "linux")]
    {
        use std::{
            io::Read,
            os::fd::AsFd,
            time::{Duration, Instant},
        };
        if std::env::args_os().take(2).count() != 1
            || std::env::vars_os().next().is_some()
            || std::env::current_dir().ok().as_deref() != Some(std::path::Path::new("/"))
            || rustix::net::sockopt::socket_type(std::io::stdin().as_fd()).ok()
                != Some(rustix::net::SocketType::SEQPACKET)
        {
            std::process::exit(78);
        }
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(15) {
            match std::io::stdin().read(&mut [0; 1]) {
                Ok(0) => std::process::exit(71),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                _ => std::process::exit(78),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    std::process::exit(78);
}
