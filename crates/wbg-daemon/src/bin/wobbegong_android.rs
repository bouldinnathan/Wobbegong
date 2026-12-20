//! App-private native process driven by the Android Activity over inherited pipes.

#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use wbg_daemon::{DaemonConfig, DaemonHandle};
use zeroize::Zeroizing;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    if start().await.is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("Wobbegong Android engine could not run.");
        ExitCode::FAILURE
    }
}

async fn start() -> Result<(), ()> {
    let path = std::env::args_os().nth(1).map(PathBuf::from).ok_or(())?;
    if !path.is_absolute() {
        return Err(());
    }

    let mut line = Zeroizing::new([0_u8; 65]);
    io::stdin().read_exact(line.as_mut()).map_err(|_| ())?;
    if line[64] != b'\n' || !line[..64].iter().all(u8::is_ascii_hexdigit) {
        return Err(());
    }
    let token = Zeroizing::new(std::str::from_utf8(&line[..64]).map_err(|_| ())?.to_owned());
    drop(line);

    let mut config = DaemonConfig::new(path);
    config.mobile_media_controls = true;
    config.reconnect_saved_relays = true;
    // The daemon applies the opt-in only when loading Router only for this vault.
    // Other modes keep the Android engine's loopback transport restriction.
    config.allow_pinned_relays_in_router_only = true;
    let mut daemon = DaemonHandle::spawn(config).await.map_err(|_| ())?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let ui = match daemon.spawn_private_ui_gateway(address, token).await {
        Ok(ui) => ui,
        Err(_) => {
            daemon.shutdown().await;
            return Err(());
        }
    };
    println!("http://{ui}/");

    // Only the native activity can grant this short-lived allowance. An old
    // wrapper that never sends observations leaves optional traffic paused.
    let daemon = tokio::task::spawn_blocking(move || {
        let mut input = io::stdin().lock();
        let mut signal = [0_u8];
        while input.read_exact(&mut signal).is_ok() {
            match signal[0] {
                b'0' => daemon.update_mobile_conditions(false),
                b'1' => daemon.update_mobile_conditions(true),
                _ => break,
            }
        }
        daemon.update_mobile_conditions(false);
        daemon
    })
    .await
    .map_err(|_| ())?;
    daemon.shutdown().await;
    Ok(())
}
