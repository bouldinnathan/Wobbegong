//! Explicit proof of private revocation delivery from the native recovery CLI.

use super::{ConfiguredRole, Result};
use crate::private_revocation_paths::{Opened, PATH_ERROR, read_path, read_retry_paths};
use std::{
    io::Write,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use wobbegong_carrier_api::{CarrierError, SealedSubmission};
use wobbegong_carrier_quic::private_path::{PrivateConnection, PrivateListener};
use wobbegong_secure_endpoint::integration_evidence::{
    ContactRevocationPathRequestV1 as Request, ContactRevocationPathResultV1 as Outcome,
    ContactRevocationPathV1, NativePrivateRevocationPathV1, REVOCATION_PATH_NOTICE_FRAMES,
};
use wobbegong_secure_identity::DeviceId;
use wobbegong_secure_repository_linux::NativeRepositoryConfig;

pub(super) const USAGE: &str = "Private QUIC       send-revocation-over-quic --path-config ABSOLUTE_FILE --lost-device LOST_ID\n\
                    queue-revocation-over-quic --path-config ABSOLUTE_FILE --lost-device LOST_ID\n\
                    receive-revocation-over-quic --path-config ABSOLUTE_FILE\n\
                    serve-revocations-over-quic --path-config ABSOLUTE_FILE\n\
                    retry-revocations-over-quic --path-config ABSOLUTE_FILE [--once]\n\
                    Queue and retry accept one private path or an ordered index of private paths.\n";
const INTERRUPTED: &str =
    "No application receipt was verified. The revocation remains available for retry.";

impl Opened {
    async fn perform(&mut self, request: Request<'_>) -> Result<Outcome> {
        match self {
            Self::First(session) => session
                .private_contact_revocation_path_v1(request)
                .await
                .map_err(|_| ()),
            Self::Recovered(session) => session
                .private_contact_revocation_path_v1(request)
                .await
                .map_err(|_| ()),
        }
        .map_err(|_| "The native vault refused this revocation operation or its private route.")
    }
}

pub(super) async fn send(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    config: &Path,
    lost: DeviceId,
) -> Result<()> {
    let path = read_path(config)?;
    let mut owner = Opened::open(profile.clone(), role).await?;
    let Outcome::Staged {
        frames,
        notice_digest,
    } = owner
        .perform(Request::Stage {
            path: path.scope(),
            lost,
            now_ms: now_ms()?,
        })
        .await?
    else {
        return Err(INTERRUPTED);
    };
    owner.lock();
    exchange(&profile, role, &path, &frames, notice_digest).await
}

async fn exchange(
    profile: &NativeRepositoryConfig,
    role: ConfiguredRole,
    path: &NativePrivateRevocationPathV1,
    frames: &[SealedSubmission],
    notice_digest: [u8; 32],
) -> Result<()> {
    let receipt = path.exchange(frames).await.map_err(|_| INTERRUPTED)?;
    let mut owner = Opened::open(profile.clone(), role)
        .await
        .map_err(|_| INTERRUPTED)?;
    let confirmed = owner
        .perform(Request::Confirm {
            path: path.scope(),
            notice_digest,
            receipt: &receipt,
            now_ms: now_ms()?,
        })
        .await;
    owner.lock();
    if !matches!(confirmed, Ok(Outcome::Confirmed)) {
        return Err(INTERRUPTED);
    }
    println!("Verified application receipt for this notice.");
    Ok(())
}

pub(super) async fn retry(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    config: &Path,
    once: bool,
) -> Result<()> {
    let (paths, indexed) = read_retry_paths(config)?;
    let routes: Vec<_> = paths
        .iter()
        .map(NativePrivateRevocationPathV1::scope)
        .collect();
    loop {
        let mut owner = Opened::open(profile.clone(), role).await?;
        let selection = owner
            .perform(Request::ScheduleRetry {
                paths: &routes,
                now_ms: now_ms()?,
            })
            .await;
        owner.lock();
        let next_due_ms = match selection? {
            Outcome::RetryReserved {
                frames,
                notice_digest,
                path_index,
            } => {
                let path = paths.get(path_index).ok_or(INTERRUPTED)?;
                let result = exchange(&profile, role, path, &frames, notice_digest).await;
                if once {
                    return result;
                }
                if let Err(error) = result {
                    eprintln!("{error}");
                }
                continue;
            }
            Outcome::RetryWaiting {
                next_due_ms: Some(next_due_ms),
                ..
            } => {
                println!("Retry deferred until Unix milliseconds {next_due_ms}.");
                if once {
                    return Ok(());
                }
                next_due_ms
            }
            Outcome::RetryWaiting {
                next_due_ms: None,
                pending,
                unroutable,
            } => {
                if indexed && unroutable {
                    return Err(
                        "Some pending notices have no eligible configured path. They remain saved in the vault.",
                    );
                }
                if pending {
                    return Err(
                        "Automatic retry limit reached. The pending notices remain saved for manual delivery.",
                    );
                }
                println!(
                    "{}",
                    if indexed {
                        "No pending contact revocations."
                    } else {
                        "No pending revocations for this contact device."
                    }
                );
                return Ok(());
            }
            _ => return Err(INTERRUPTED),
        };
        let delay = next_due_ms.saturating_sub(now_ms()?);
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
}

pub(super) async fn receive(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    config: &Path,
) -> Result<()> {
    let (listener, route) = bind_receiver(config)?;
    let mut connection = listener.accept().await.map_err(|_| PATH_ERROR)?;
    let result = receive_notice(&mut connection, profile, role, route).await;
    connection.close().await;
    result
}

pub(super) async fn serve(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    config: &Path,
) -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| PATH_ERROR)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(|_| PATH_ERROR)?;
    let (mut listener, route) = bind_receiver(config)?;
    notify_listening().map_err(|_| "Could not report private QUIC listener readiness.")?;
    loop {
        let result = tokio::select! {
            biased;
            _ = interrupt.recv() => return Ok(()),
            _ = terminate.recv() => return Ok(()),
            accepted = listener.accept_next() => accepted,
        };
        let mut session = match result {
            Ok(Some(session)) => session,
            Ok(None) | Err(CarrierError::AuthenticationFailed) => continue,
            Err(_) => return Err(PATH_ERROR),
        };
        let result = receive_notice(session.connection(), profile.clone(), role, route).await;
        session.close().await;
        if let Err(error) = result {
            eprintln!("{error}");
        }
    }
}

fn notify_listening() -> std::io::Result<()> {
    use std::{
        os::linux::net::SocketAddrExt,
        os::unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    };

    let Some(endpoint) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let address = match endpoint.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(endpoint)?,
    };
    UnixDatagram::unbound()?
        .send_to_addr(b"READY=1", &address)
        .map(|_| ())
}

fn bind_receiver(config: &Path) -> Result<(PrivateListener, ContactRevocationPathV1)> {
    let path = read_path(config)?;
    let route = path.scope();
    let listener = path.listen().map_err(|_| PATH_ERROR)?;
    println!(
        "Private QUIC revocation listener ready at {}",
        listener.local_addr().map_err(|_| PATH_ERROR)?
    );
    std::io::stdout().lock().flush().map_err(|_| PATH_ERROR)?;
    Ok((listener, route))
}

async fn receive_notice(
    connection: &mut PrivateConnection,
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    route: ContactRevocationPathV1,
) -> Result<()> {
    let mut frames = Vec::with_capacity(REVOCATION_PATH_NOTICE_FRAMES);
    for _ in 0..REVOCATION_PATH_NOTICE_FRAMES {
        frames.push(
            connection
                .receive(now_ms()?)
                .await
                .map_err(|_| "Could not receive a complete private revocation notice.")?,
        );
    }
    let mut owner = Opened::open(profile, role).await?;
    let applied = owner
        .perform(Request::Apply {
            path: route,
            frames: &frames,
            now_ms: now_ms()?,
        })
        .await;
    owner.lock();
    let Outcome::Applied { changed, receipt } = applied? else {
        return Err("The native vault did not apply a revocation.");
    };
    if changed {
        println!("Revocation applied on this device.");
    } else {
        println!("Revocation already applied on this device.");
    }
    connection.send(&receipt, now_ms()?).await.map_err(
        |_| "The revocation is applied here. The application receipt could not be returned.",
    )?;
    let _ = connection.wait_for_peer_close().await;
    Ok(())
}

fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .ok_or("Could not read the local path clock.")
}
