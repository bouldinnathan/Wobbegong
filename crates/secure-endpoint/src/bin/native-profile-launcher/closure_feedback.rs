//! Fixed historical feedback, never a delivery or cleanup receipt.
use wobbegong_secure_client_session::CoreClosureNoticeV1;

pub(super) const USAGE: &str = "Optional inert feedback prefix: --closure-presenter ABSOLUTE_FILE --authorize-closure-presenter-sha256 INDEPENDENTLY_AUTHORIZED_HEX -- followed by a normal client launch command. The exact presenter and configured desktop require independent trust; feedback carries no retry or delivery authority.";

pub(super) struct Authorization {
    path: std::path::PathBuf,
    digest: [u8; 32],
}

pub(super) fn arguments(
    values: &mut std::iter::Peekable<impl Iterator<Item = std::ffi::OsString>>,
) -> Result<Option<Authorization>, ()> {
    use std::ffi::OsStr;
    if values.peek().is_none_or(|v| v != "--closure-presenter") {
        return Ok(None);
    }
    values.next();
    let path = values.next().ok_or(())?;
    let path = super::config::absolute_path(path.to_str().ok_or(())?)?;
    if values.next().as_deref() != Some(OsStr::new("--authorize-closure-presenter-sha256")) {
        return Err(());
    }
    let digest = values.next().ok_or(())?;
    let digest = super::config::hex32(digest.to_str().ok_or(())?)?;
    if values.next().as_deref() != Some(OsStr::new("--"))
        || !values.peek().is_some_and(|v| {
            matches!(
                v.to_str(),
                Some(
                    "--config"
                        | "--authenticated-config"
                        | "--credential-host-config"
                        | "--contact-prompt-config"
                )
            )
        })
    {
        return Err(());
    }
    Ok(Some(Authorization { path, digest }))
}

impl Authorization {
    pub(super) fn stage(
        &self,
    ) -> Result<wobbegong_secure_client_session::LinuxClientExecutableV1, ()> {
        wobbegong_secure_client_session::LinuxClientExecutableV1::stage_authorized_local_build(
            super::config::open_regular(&self.path)?,
            self.digest,
        )
        .map_err(|_| ())
    }
}

fn packet(notice: Option<CoreClosureNoticeV1>) -> [u8; 8] {
    let category = match notice {
        Some(CoreClosureNoticeV1::SendRefused) => 1,
        Some(CoreClosureNoticeV1::SendQueued) => 2,
        Some(CoreClosureNoticeV1::Unsupported) => 3,
        _ => 0,
    };
    [b'W', b'B', b'G', b'N', 1, category, 0, 0]
}

pub(super) fn present(
    executable: wobbegong_secure_client_session::LinuxClientExecutableV1,
    desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
    notice: Option<CoreClosureNoticeV1>,
    interrupt: &mut tokio::signal::unix::Signal,
    terminate: &mut tokio::signal::unix::Signal,
) -> Result<(), ()> {
    use rustix::{
        io::Errno,
        net::{SendFlags, send},
    };
    use std::time::Duration;
    use tokio::time::{Instant, sleep};
    use wobbegong_secure_client_session::{ClientChildStopV1, LinuxClientChildV1};

    // This runtime owns only presentation and cancellation, never old native
    // work. Existing cancellation listeners retain events arriving during cleanup.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    runtime.block_on(async {
        // Refuse already-queued shutdown before allocating a presentation child.
        tokio::select! {
            biased;
            _ = interrupt.recv() => return Err(()),
            _ = terminate.recv() => return Err(()),
            () = std::future::ready(()) => (),
        }
        let mut child =
            LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(executable, desktop)
                .map_err(|_| ())?;
        let driving = async {
            let bytes = packet(notice);
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if Instant::now() >= deadline {
                    return Err(());
                }
                let fd = child.bootstrap_fd().map_err(|_| ())?;
                match send(fd, &bytes, SendFlags::DONTWAIT | SendFlags::NOSIGNAL) {
                    Ok(8) => break,
                    Err(Errno::AGAIN | Errno::INTR) => sleep(Duration::from_millis(2)).await,
                    _ => return Err(()),
                }
            }
            loop {
                if let Some(status) = child.poll_exit().map_err(|_| ())? {
                    return if status.success() { Ok(()) } else { Err(()) };
                }
                sleep(Duration::from_millis(10)).await;
            }
        };
        let result = {
            tokio::pin!(driving);
            tokio::select! {
                biased;
                _ = interrupt.recv() => Err(()),
                _ = terminate.recv() => Err(()),
                result = &mut driving => result,
            }
        };
        if child.shutdown() != ClientChildStopV1::DirectChildReaped {
            return Err(());
        }
        result
    })
}

pub(super) fn message(notice: Option<CoreClosureNoticeV1>) -> &'static str {
    match notice {
        Some(CoreClosureNoticeV1::SendQueued) => {
            "A send was queued locally before the connection closed. Other attempts and current delivery status are unknown. Reconnect and check before retrying."
        }
        Some(CoreClosureNoticeV1::SendRefused) => {
            "A send was refused before the connection closed. Other attempts may have a different outcome. Reconnect and check before retrying."
        }
        Some(CoreClosureNoticeV1::Unsupported) => {
            "An operation was unsupported before the connection closed. The outcome of other attempts is unknown. Reconnect and check before retrying."
        }
        None | Some(CoreClosureNoticeV1::Unavailable | CoreClosureNoticeV1::SendUncertain) => {
            "The connection closed without a confirmed outcome for your attempts. Reconnect and check before retrying."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_presenter_prefix_requires_independent_digest_and_launch_mode() {
        let parse = |items: Vec<&str>| {
            arguments(&mut items.into_iter().map(std::ffi::OsString::from).peekable())
        };
        let digest = "01".repeat(32);
        assert!(parse(vec!["--config"]).unwrap().is_none());
        let accepted = parse(vec![
            "--closure-presenter",
            "/owned/presenter",
            "--authorize-closure-presenter-sha256",
            &digest,
            "--",
            "--config",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(accepted.path, std::path::Path::new("/owned/presenter"));
        assert_eq!(accepted.digest, [1; 32]);
        for mode in [
            "--prepare-new-profile",
            "--create-profile-config",
            "--help",
            "other",
        ] {
            assert!(
                parse(vec![
                    "--closure-presenter",
                    "/owned/presenter",
                    "--authorize-closure-presenter-sha256",
                    &digest,
                    "--",
                    mode
                ])
                .is_err()
            );
        }
        for path in ["relative", "/owned/../presenter"] {
            assert!(
                parse(vec![
                    "--closure-presenter",
                    path,
                    "--authorize-closure-presenter-sha256",
                    &digest,
                    "--",
                    "--config"
                ])
                .is_err()
            );
        }
        assert!(parse(vec!["--closure-presenter", "/owned/presenter"]).is_err());
        assert!(
            parse(vec![
                "--closure-presenter",
                "/owned/presenter",
                "--authorize-closure-presenter-sha256",
                "bad",
                "--",
                "--config"
            ])
            .is_err()
        );
        assert!(
            parse(vec![
                "--closure-presenter",
                "/owned/presenter",
                "--authorize-closure-presenter-sha256",
                &digest,
                "--config"
            ])
            .is_err()
        );
    }

    #[test]
    fn fixed_packet_maps_missing_and_unconfirmed_outcomes_conservatively() {
        for (notice, category) in [
            (None, 0),
            (Some(CoreClosureNoticeV1::Unavailable), 0),
            (Some(CoreClosureNoticeV1::SendUncertain), 0),
            (Some(CoreClosureNoticeV1::SendRefused), 1),
            (Some(CoreClosureNoticeV1::SendQueued), 2),
            (Some(CoreClosureNoticeV1::Unsupported), 3),
        ] {
            assert_eq!(packet(notice), [b'W', b'B', b'G', b'N', 1, category, 0, 0]);
        }
    }

    #[test]
    fn missing_and_unconfirmed_history_share_conservative_fallback() {
        assert_eq!(
            message(None),
            message(Some(CoreClosureNoticeV1::Unavailable))
        );
        assert_eq!(
            message(None),
            message(Some(CoreClosureNoticeV1::SendUncertain))
        );
        assert!(message(None).contains("without a confirmed outcome"));
    }

    #[test]
    fn recorded_history_never_claims_the_outcome_of_unobserved_attempts() {
        for notice in [
            CoreClosureNoticeV1::SendQueued,
            CoreClosureNoticeV1::SendRefused,
            CoreClosureNoticeV1::Unsupported,
        ] {
            let text = message(Some(notice));
            assert!(text.contains("Other attempts") || text.contains("other attempts"));
            assert!(text.ends_with("Reconnect and check before retrying."));
        }
        assert!(message(Some(CoreClosureNoticeV1::SendQueued)).contains("queued locally"));
        assert!(
            message(Some(CoreClosureNoticeV1::SendQueued))
                .contains("current delivery status are unknown")
        );
    }
}
