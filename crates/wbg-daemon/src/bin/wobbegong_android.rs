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
    let mut args = std::env::args_os().skip(1);
    let path = args.next().map(PathBuf::from).ok_or(())?;
    let mode = args.next();
    if !path.is_absolute() || args.next().is_some() {
        return Err(());
    }
    // Short-lived workers use a separate entry point. They never create
    // a profile, listen for IPC, start a WebView or collect queued mail.
    if let Some(mode) = mode {
        match mode.to_str() {
            Some("--mailbox-target") => {
                let id = wbg_daemon::mobile_mailbox_target(&path).map_err(|_| ())?;
                println!("{id}");
            }
            Some("--mailbox-check") => {
                let mut input = Zeroizing::new([0u8; 66]);
                let mut pipe = io::stdin().take(66);
                let mut used = 0;
                while used < input.len() {
                    let n = pipe.read(&mut input[used..]).map_err(|_| ())?;
                    if n == 0 {
                        break;
                    }
                    used += n;
                }
                if used != 65
                    || input[64] != b'\n'
                    || !input[..64]
                        .iter()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(());
                }
                let target = std::str::from_utf8(&input[..64]).map_err(|_| ())?;
                let waiting = wbg_daemon::check_mobile_mailbox(&path, target)
                    .await
                    .map_err(|_| ())?;
                println!("{}", if waiting { "waiting" } else { "empty" });
            }
            _ => return Err(()),
        }
        return Ok(());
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
