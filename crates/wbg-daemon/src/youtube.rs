//! Bind playback sync to the selected link and load an optional desktop copy.

use reqwest::Url;

fn valid_video_id(video_id: &str) -> bool {
    video_id.len() == 11
        && video_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[cfg(target_os = "linux")]
fn companion_bin() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let bin = exe.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    Some(bin.parent()?.join("libexec/wobbegong-media/bin"))
}

#[cfg(target_os = "linux")]
fn trusted_program(path: &std::path::Path, name: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let uid = rustix::process::geteuid().as_raw();
    path.file_name().is_some_and(|file| file == name)
        && path.ancestors().all(|part| {
            part.symlink_metadata().is_ok_and(|info| {
                let sticky = info.is_dir() && info.uid() == 0 && info.mode() & 0o1000 != 0;
                (info.uid() == 0 || info.uid() == uid)
                    && (info.mode() & 0o022 == 0 || sticky)
                    && if part == path {
                        info.is_file() && info.mode() & 0o111 != 0
                    } else {
                        info.is_dir()
                    }
            })
        })
}

#[cfg(target_os = "linux")]
pub(crate) fn downloader() -> Option<std::path::PathBuf> {
    use std::path::PathBuf;
    let local = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .map(|home| home.join(".local/bin/yt-dlp"));
    // Prefer the matched helper pair in a self-contained desktop preview.
    // Otherwise use the distribution helper or a resolved pipx installation.
    companion_bin()
        .map(|bin| bin.join("yt-dlp"))
        .into_iter()
        .chain([
            PathBuf::from("/usr/bin/yt-dlp"),
            PathBuf::from("/usr/local/bin/yt-dlp"),
        ])
        .chain(local)
        .filter_map(|path| path.canonicalize().ok())
        .find(|path| trusted_program(path, "yt-dlp"))
}

#[cfg(target_os = "linux")]
pub(crate) async fn download_video(
    video_id: &str,
) -> crate::error::Result<(&'static str, Vec<u8>)> {
    let program =
        downloader().ok_or_else(|| crate::error::DaemonError::NotFound("video helper".into()))?;
    download_with(&program, video_id).await
}

#[cfg(target_os = "linux")]
async fn download_with(
    program: &std::path::Path,
    video_id: &str,
) -> crate::error::Result<(&'static str, Vec<u8>)> {
    use crate::error::DaemonError;
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    const LIMIT: usize = 256 * 1024 * 1024;
    if !valid_video_id(video_id) {
        return Err(DaemonError::InvalidInput("Invalid video ID".into()));
    }
    // One combined stream, piped directly to this process. Never accept a
    // command, URL, cookie file or output path from the caller.
    let mut node = companion_bin()
        .filter(|bin| program.parent() == Some(bin.as_path()))
        .and_then(|bin| bin.join("node").canonicalize().ok())
        .into_iter()
        .chain([std::path::PathBuf::from("/usr/bin/node")])
        .find(|path| trusted_program(path, "node"));
    loop {
        let mut command = tokio::process::Command::new(program);
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .args([
                "--ignore-config",
                "--no-plugin-dirs",
                "--no-cache-dir",
                "--no-playlist",
                "--no-progress",
                "--no-warnings",
                "--match-filters",
                "live_status~=^(not_live|was_live)$ & availability=public",
                "--fixup",
                "never",
                "--max-filesize",
                &LIMIT.to_string(),
                "--format",
                "best[protocol=https][ext=mp4]/best[protocol=https][ext=webm]",
                "--output",
                "-",
            ]);
        if let Some(runtime) = &node {
            command
                .arg("--js-runtimes")
                .arg(format!("node:{}", runtime.display()));
        }
        let mut child = command
            .arg("--")
            .arg(format!("https://www.youtube.com/watch?v={video_id}"))
            .spawn()
            .map_err(|_| DaemonError::ProviderUnavailable)?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or(DaemonError::ProviderUnavailable)?;
        let stderr = child
            .stderr
            .take()
            .ok_or(DaemonError::ProviderUnavailable)?;
        // Read both pipes concurrently. Never return or log provider diagnostics.
        let mut bytes = Vec::new();
        let mut diagnostics = Vec::new();
        tokio::try_join!(
            async {
                (&mut stdout)
                    .take(LIMIT as u64)
                    .read_to_end(&mut bytes)
                    .await?;
                if bytes.len() == LIMIT && stdout.read(&mut [0]).await? != 0 {
                    return Err(DaemonError::PayloadTooLarge);
                }
                Ok(())
            },
            async {
                stderr.take(16 * 1024).read_to_end(&mut diagnostics).await?;
                Ok(())
            }
        )?;
        let status = child.wait().await?;
        if status.success()
            && let Some(mime) = video_mime(&bytes)
        {
            return Ok((mime, bytes));
        }
        let reason = String::from_utf8_lossy(&diagnostics);
        // Older distro helpers reject this option before making a request.
        if node.is_some()
            && status.code() == Some(2)
            && bytes.is_empty()
            && reason.contains("no such option: --js-runtimes")
        {
            node = None;
            continue;
        }
        return Err(if reason.contains("larger than max-filesize") {
            DaemonError::PayloadTooLarge
        } else if reason.contains("HTTP Error 403:") {
            DaemonError::Forbidden("video source refused the request".into())
        } else if reason.contains("timed out") {
            DaemonError::RequestTimeout
        } else {
            DaemonError::ProviderUnavailable
        });
    }
}

#[cfg(target_os = "linux")]
fn video_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.get(4..8) == Some(b"ftyp") {
        Some("video/mp4")
    } else if bytes.starts_with(b"\x1a\x45\xdf\xa3") {
        Some("video/webm")
    } else {
        None
    }
}

pub(crate) fn is_youtube_web_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    matches!(host, "youtube.com" | "youtu.be" | "youtube-nocookie.com")
        || host.ends_with(".youtube.com")
        || host.ends_with(".youtube-nocookie.com")
}

pub(crate) fn message_has_video(body: &str, video_id: &str) -> bool {
    valid_video_id(video_id)
        && body
            .split(|ch: char| {
                ch.is_whitespace() || matches!(ch, '<' | '>' | '"' | '\'' | '(' | ')')
            })
            .any(|word| link_has_video(word.trim_end_matches(['.', ',', ';', ':', '!']), video_id))
}

fn link_has_video(raw: &str, video_id: &str) -> bool {
    if !raw.starts_with("https://") && !raw.starts_with("http://") {
        return false;
    }
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() || url.port().is_some() {
        return false;
    }
    let host = url.host_str().unwrap_or_default().trim_end_matches('.');
    let path = url.path();
    if host == "youtu.be" {
        return path
            .strip_prefix('/')
            .is_some_and(|id| id == video_id || id.strip_suffix('/') == Some(video_id));
    }
    if !matches!(
        host,
        "youtube.com" | "www.youtube.com" | "m.youtube.com" | "www.youtube-nocookie.com"
    ) {
        return false;
    }
    if path == "/watch" && host != "www.youtube-nocookie.com" {
        let mut ids = url.query_pairs().filter(|(key, _)| key == "v");
        return ids.next().is_some_and(|(_, id)| id == video_id) && ids.next().is_none();
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    path.rsplit_once('/').is_some_and(|(prefix, id)| {
        matches!(prefix, "/shorts" | "/live" | "/embed") && id == video_id
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn desktop_video_uses_only_the_selected_public_id_and_rejects_partial_output() {
        use crate::error::DaemonError;
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::tempdir().unwrap();
        let stub = home.path().join("yt-dlp");
        std::fs::write(
            &stub,
            r#"#!/bin/sh
test -z "$HOME" && test "$PATH" = /usr/bin:/bin || exit 1
test "$1" = --ignore-config && test "$2" = --no-plugin-dirs || exit 1
case "$*" in
    *'live_status~=^(not_live|was_live)$ & availability=public'*) ;;
    *) exit 1 ;;
esac
case "$*" in
    *--js-runtimes*) echo 'yt-dlp: error: no such option: --js-runtimes' >&2; exit 2 ;;
esac
while test "$#" -gt 2; do shift; done
test "$1" = -- || exit 1
case "$2" in
    *Fixture_003) echo 'File is larger than max-filesize' >&2; exit 1 ;;
    *Fixture_004) echo 'Connection timed out' >&2; exit 1 ;;
    *Fixture_005) echo 'ERROR: unable to download video data: HTTP Error 403: Forbidden' >&2; exit 1 ;;
esac
printf '\000\000\000\014ftypisom'
test "$2" = 'https://www.youtube.com/watch?v=Fixture_001'
"#,
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();
        let (mime, bytes) = download_with(&stub, "Fixture_001").await.unwrap();
        assert_eq!(mime, "video/mp4");
        assert_eq!(bytes, b"\0\0\0\x0cftypisom");
        assert!(matches!(
            download_with(&stub, "Fixture_002").await,
            Err(DaemonError::ProviderUnavailable)
        ));
        assert!(matches!(
            download_with(&stub, "Fixture_003").await,
            Err(DaemonError::PayloadTooLarge)
        ));
        assert!(matches!(
            download_with(&stub, "Fixture_004").await,
            Err(DaemonError::RequestTimeout)
        ));
        assert!(matches!(
            download_with(&stub, "Fixture_005").await,
            Err(DaemonError::Forbidden(_))
        ));
        assert!(matches!(
            download_with(&stub, "../bad/path").await,
            Err(DaemonError::InvalidInput(_))
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_video_only_accepts_recognized_media() {
        assert_eq!(video_mime(b"\0\0\0\x18ftypisom"), Some("video/mp4"));
        assert_eq!(video_mime(b"\x1a\x45\xdf\xa3\x88"), Some("video/webm"));
        assert_eq!(video_mime(b"<html>Error</html>"), None);
        assert_eq!(video_mime(b""), None);
    }

    #[test]
    fn sync_requires_an_unambiguous_video_in_the_message() {
        let id = "Fixture_001";
        assert!(message_has_video(
            "Watch (https://youtu.be/Fixture_001).",
            id
        ));
        for url in [
            "https://youtube.com/watch?v=Fixture_001&v=WrongVideo0",
            "https://youtube.com.example/watch?v=Fixture_001",
            "https://youtu.be/Fixture_001/other",
        ] {
            assert!(!message_has_video(url, id));
        }
        for bad in ["id=a,b,c123", "../bad/path", "short", "Fixture_001#other"] {
            assert!(!valid_video_id(bad));
        }
    }
}
