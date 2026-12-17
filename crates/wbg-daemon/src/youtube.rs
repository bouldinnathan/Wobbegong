//! Consent-gated lookup of a single video's status via the official YouTube Data API.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use reqwest::{Client, Url, header::HeaderValue};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::config::open_private_local_file;
use crate::error::{DaemonError, Result};
use crate::service::DaemonCore;

const VIDEOS_API: &str = "https://www.googleapis.com/youtube/v3/videos";
const MAX_REPLY_BYTES: usize = 16 * 1024;
const MAX_API_KEY_BYTES: usize = 256;

#[derive(Deserialize)]
pub(crate) struct YouTubeCheckRequest {
    video_id: String,
    user_consented: bool,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum YouTubeEligibility {
    Eligible,
    Unconfigured,
    Unknown,
    MadeForKids,
    Restricted,
}

#[derive(Serialize)]
pub(crate) struct YouTubeCheckResponse {
    eligibility: YouTubeEligibility,
}

#[derive(Deserialize)]
struct VideosReply {
    items: Vec<Video>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Video {
    id: String,
    status: Option<VideoStatus>,
    content_details: Option<ContentDetails>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VideoStatus {
    made_for_kids: Option<bool>,
    embeddable: Option<bool>,
    privacy_status: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContentDetails {
    content_rating: Option<ContentRating>,
    region_restriction: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContentRating {
    yt_rating: Option<String>,
}

pub(crate) struct YouTubeMetadata {
    client: Client,
    api_key: HeaderValue,
    requests: Semaphore,
}

fn read_api_key(path: &Path) -> Option<HeaderValue> {
    let mut key = Zeroizing::new(String::with_capacity(MAX_API_KEY_BYTES + 1));
    open_private_local_file(path)
        .ok()?
        .take((MAX_API_KEY_BYTES + 1) as u64)
        .read_to_string(&mut key)
        .ok()?;
    let trimmed = key.trim();
    if key.len() > MAX_API_KEY_BYTES
        || trimmed.is_empty()
        || trimmed.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return None;
    }
    let mut api_key = HeaderValue::from_str(trimmed).ok()?;
    api_key.set_sensitive(true);
    Some(api_key)
}

impl YouTubeMetadata {
    pub(crate) fn from_environment() -> Option<Self> {
        if cfg!(target_os = "android") {
            return None;
        }
        let path = std::env::var_os("WBG_YOUTUBE_DATA_API_KEY_FILE")?;
        let api_key = read_api_key(Path::new(&path))?;
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .ok()?;
        Some(Self {
            client,
            api_key,
            requests: Semaphore::new(2),
        })
    }

    async fn check(&self, video_id: &str) -> Result<YouTubeEligibility> {
        let unavailable = |_| DaemonError::ProviderUnavailable;
        let _permit = self
            .requests
            .try_acquire()
            .map_err(|_| DaemonError::ProviderUnavailable)?;
        let mut reply = self.client.get(VIDEOS_API)
            .header("X-Goog-Api-Key", self.api_key.clone())
            .query(&[
                ("part", "id,status,contentDetails"),
                ("id", video_id),
                ("fields", "items(id,status(madeForKids,embeddable,privacyStatus),contentDetails(duration,contentRating(ytRating),regionRestriction))"),
            ])
            .send().await.map_err(unavailable)?;
        if !reply.status().is_success()
            || reply
                .content_length()
                .is_some_and(|size| size > MAX_REPLY_BYTES as u64)
        {
            return Err(DaemonError::ProviderUnavailable);
        }
        let mut body = Vec::new();
        while let Some(bytes) = reply.chunk().await.map_err(unavailable)? {
            if bytes.len() > MAX_REPLY_BYTES - body.len() {
                return Err(DaemonError::ProviderUnavailable);
            }
            body.extend_from_slice(&bytes);
        }
        let status = serde_json::from_slice(&body).map_err(|_| DaemonError::ProviderUnavailable)?;
        Ok(eligibility_for(status, video_id))
    }
}

fn valid_video_id(video_id: &str) -> bool {
    video_id.len() == 11
        && video_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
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

fn eligibility_for(reply: VideosReply, video_id: &str) -> YouTubeEligibility {
    use YouTubeEligibility::*;
    let [video] = reply.items.as_slice() else {
        return Unknown;
    };
    if video.id != video_id {
        return Unknown;
    }
    let Some(status) = &video.status else {
        return Unknown;
    };
    match status.made_for_kids {
        Some(true) => return MadeForKids,
        None => return Unknown,
        Some(false) => {}
    }
    match (status.embeddable, status.privacy_status.as_deref()) {
        (Some(true), Some("public" | "unlisted")) => {}
        (Some(false), _) | (_, Some("private")) => return Restricted,
        _ => return Unknown,
    }
    let Some(details) = &video.content_details else {
        return Unknown;
    };
    if details.region_restriction.is_some()
        || details
            .content_rating
            .as_ref()
            .is_some_and(|rating| rating.yt_rating.is_some())
    {
        return Restricted;
    }
    Eligible
}

impl DaemonCore {
    pub(crate) async fn check_youtube_video(
        &self,
        req: YouTubeCheckRequest,
    ) -> Result<YouTubeCheckResponse> {
        let eligibility = self
            .preview_in_vault(req.user_consented, async {
                if !valid_video_id(&req.video_id) {
                    return Err(DaemonError::InvalidInput(
                        "expected a single YouTube video ID".into(),
                    ));
                }
                match &self.youtube_metadata {
                    Some(provider) => provider.check(&req.video_id).await,
                    None => Ok(YouTubeEligibility::Unconfigured),
                }
            })
            .await?;
        Ok(YouTubeCheckResponse { eligibility })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn youtube_api_key_requires_a_bounded_private_file() {
        use std::fs;
        #[cfg(unix)]
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provider-fixture");
        fs::write(&path, b"fixture-key\n").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_api_key(&path).is_some_and(|key| key.is_sensitive()));
        #[cfg(unix)]
        {
            let linked = dir.path().join("linked-fixture");
            symlink(&path, &linked).unwrap();
            assert!(read_api_key(&linked).is_none());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_api_key(&path).is_none());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&path, vec![b'a'; MAX_API_KEY_BYTES + 1]).unwrap();
        assert!(read_api_key(&path).is_none());
    }

    #[test]
    fn youtube_requires_current_explicit_status_for_the_exact_video() {
        let id = "Fixture_001";
        let mut reply = json!({ "items": [{
            "id": id, "status": {"madeForKids": false, "embeddable": true, "privacyStatus": "public"},
            "contentDetails": {}
        }] });
        let check = |reply: &serde_json::Value| {
            eligibility_for(serde_json::from_value(reply.clone()).unwrap(), id)
        };
        assert_eq!(check(&reply), YouTubeEligibility::Eligible);
        reply["items"][0]["status"]["madeForKids"] = json!(true);
        assert_eq!(check(&reply), YouTubeEligibility::MadeForKids);
        reply["items"][0]["status"]["madeForKids"] = json!(null);
        assert_eq!(check(&reply), YouTubeEligibility::Unknown);
        reply["items"][0]["status"]["madeForKids"] = json!(false);
        reply["items"][0]["status"]["embeddable"] = json!(false);
        assert_eq!(check(&reply), YouTubeEligibility::Restricted);
        reply["items"][0]["status"]["embeddable"] = json!(true);
        reply["items"][0]["contentDetails"]["regionRestriction"] = json!({"blocked": ["US"]});
        assert_eq!(check(&reply), YouTubeEligibility::Restricted);
        reply["items"][0]["id"] = json!("Other_Id001");
        assert_eq!(check(&reply), YouTubeEligibility::Unknown);
        assert_eq!(check(&json!({ "items": [] })), YouTubeEligibility::Unknown);
    }

    #[test]
    fn youtube_video_id_cannot_change_the_api_request() {
        assert!(valid_video_id("Fixture_001"));
        for bad in ["id=a,b,c123", "../bad/path", "short", "Fixture_001#other"] {
            assert!(!valid_video_id(bad));
        }
    }
}
