//! Explicit Commons acquisition of media marked CC0 or public domain.

use std::future::Future;
use std::io::Cursor;
use std::sync::{Arc, Weak};
use std::time::Duration;

use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use tokio::sync::watch;
use wbg_crypto::MEDIA_CHUNK_BYTES;
use wbg_overlay::DEFAULT_IO_TIMEOUT;
use wbg_vault::vault::AttachmentInventoryFilter;
use wbg_vault::{MessageScopeKind, VaultDb};
use zeroize::Zeroizing;
use zune_core::{bytestream::ZCursor, options::DecoderOptions};

use crate::error::{DaemonError, Result};
use crate::ipc::percent_decode_segment;
use crate::media_repair::{dm_attachment, validate_replica_extent};
use crate::replicas::TAG_BYTES;
use crate::service::{DaemonCore, MediaDraft, MediaReadSource, during_vault_session};
use crate::types::{AttachmentRef, CommonsMediaSource, MediaUploadResponse};
use crate::unfurl::{checked_preview_addresses, sanitize_plain_text};

const API: &str = "https://commons.wikimedia.org/w/api.php";
const OPENVERSE_IMAGES: &str = "https://api.openverse.org/v1/images/";
const OPENVERSE_COMMONS_PAGE: &str = "https://commons.wikimedia.org/w/index.php?curid=";
const USER_AGENT: &str = concat!(
    "Wobbegong/",
    env!("CARGO_PKG_VERSION"),
    " (https://github.com/bouldinnathan/Wobbegong)"
);
const MAX_GIF_BYTES: usize = 2 * 1024 * 1024;
const MAX_STILL_BYTES: usize = 8 * 1024 * 1024;
const MAX_STILL_DIMENSION: u32 = 4096;
const MAX_STILL_PIXELS: u32 = 4 * 1024 * 1024;
const MAX_STILL_DECODE_BYTES: usize = MAX_STILL_PIXELS as usize * 4;
const MAX_VIDEO_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSON_BYTES: usize = 256 * 1024;
const MAX_DIMENSION: u32 = 1024;
const MAX_VIDEO_DIMENSION: u32 = 1920;
const MAX_VIDEO_PIXELS: u32 = 1920 * 1080;
const MAX_VIDEO_SECONDS: f64 = 180.0;
const MAX_FRAMES: usize = 256;
const MAX_PIXELS: u64 = 32 * 1024 * 1024;
const COMMONS_CACHE_PAGE: u32 = 24;
const MAX_SEARCH_PAGES: u32 = 5;

#[derive(Deserialize)]
pub(crate) struct CommonsSearchRequest {
    query: String,
    offset: Option<u32>,
    #[serde(default)]
    provider: SearchProvider,
    user_consented: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum SearchProvider {
    #[default]
    Wikimedia,
    Openverse,
}

#[derive(Deserialize)]
struct OpenverseReply {
    page_count: u32,
    results: Vec<OpenverseImage>,
}

#[derive(Deserialize)]
struct OpenverseImage {
    source: Option<String>,
    license: Option<String>,
    mature: Option<bool>,
    foreign_landing_url: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct CommonsAcquireRequest {
    contact_id: String,
    page_id: u64,
    revision: String,
    user_consented: bool,
}

#[derive(Deserialize)]
pub(crate) struct CommonsPreviewRequest {
    contact_id: String,
    url: String,
    user_consented: bool,
}

#[derive(Deserialize)]
struct QueryReply {
    query: Option<QueryPages>,
    error: Option<Value>,
    #[serde(rename = "continue")]
    continuation: Option<QueryContinuation>,
}

impl QueryReply {
    fn into_pages(self) -> Vec<WikiPage> {
        self.query.map_or_else(Vec::new, |query| query.pages)
    }

    fn next_search_offset(&self, kind: CommonsSearchKind, offset: u32) -> Option<u32> {
        self.continuation
            .as_ref()?
            .gsroffset
            .filter(|&next| next > offset && next < kind.search_page_size() * MAX_SEARCH_PAGES)
    }
}

#[derive(Deserialize)]
struct QueryContinuation {
    gsroffset: Option<u32>,
}

#[derive(Deserialize)]
struct QueryPages {
    #[serde(default)]
    pages: Vec<WikiPage>,
}

#[derive(Deserialize)]
struct WikiPage {
    pageid: Option<u64>,
    ns: Option<i32>,
    title: Option<String>,
    index: Option<u32>,
    #[serde(default)]
    missing: bool,
    #[serde(default)]
    invalid: bool,
    #[serde(default)]
    imageinfo: Vec<ImageInfo>,
}

#[derive(Deserialize)]
struct ImageInfo {
    mime: Option<String>,
    url: Option<String>,
    descriptionurl: Option<String>,
    sha1: Option<String>,
    size: Option<usize>,
    width: Option<u32>,
    height: Option<u32>,
    duration: Option<f64>,
    #[serde(default)]
    extmetadata: Value,
}

#[derive(Serialize)]
struct MediaChoice {
    title: String,
    size: usize,
    width: u32,
    height: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    duration: Option<f64>,
    source: CommonsMediaSource,
}

struct EligibleMedia {
    choice: MediaChoice,
    file_url: Url,
}

struct CommonsSession {
    vault: Weak<VaultDb>,
    lifetime: watch::Receiver<()>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MediaKind {
    Gif,
    Png,
    Jpeg,
    Webm,
}

impl MediaKind {
    fn for_title(title: &str) -> Option<Self> {
        match title.rsplit_once('.')?.1.to_ascii_lowercase().as_str() {
            "gif" => Some(Self::Gif),
            "png" => Some(Self::Png),
            "jpg" | "jpeg" => Some(Self::Jpeg),
            "webm" => Some(Self::Webm),
            _ => None,
        }
    }

    pub(crate) fn mime(self) -> &'static str {
        match self {
            Self::Gif => "image/gif",
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webm => "video/webm",
        }
    }

    fn limits(self) -> (usize, u32) {
        match self {
            Self::Gif => (MAX_GIF_BYTES, MAX_DIMENSION),
            Self::Png | Self::Jpeg => (MAX_STILL_BYTES, MAX_STILL_DIMENSION),
            Self::Webm => (MAX_VIDEO_BYTES, MAX_VIDEO_DIMENSION),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommonsSearchKind {
    Gif,
    Image,
    Video,
}

impl CommonsSearchKind {
    fn search_page_size(self) -> u32 {
        if self == Self::Video { 24 } else { 12 }
    }

    fn eligible_page(self, page: WikiPage) -> Option<EligibleMedia> {
        let kind = match self {
            Self::Gif => MediaKind::Gif,
            Self::Video => MediaKind::Webm,
            Self::Image => match MediaKind::for_title(page.title.as_deref()?)? {
                kind @ (MediaKind::Png | MediaKind::Jpeg) => kind,
                _ => return None,
            },
        };
        let media = eligible(page, kind)?;
        if self == Self::Image && commons_file_title(&media.choice.source.page_url, kind).is_err() {
            return None;
        }
        Some(media)
    }
}

fn valid_revision(revision: &str) -> bool {
    revision.len() == 40 && revision.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn restricted_url(raw: &str, host: &str, prefix: &str, strip_tracking: bool) -> Option<Url> {
    if raw.len() > 2048
        || raw
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return None;
    }
    let mut url = Url::parse(raw).ok()?;
    if url.query().is_some() {
        if !strip_tracking
            || !url.query_pairs().all(|(key, _)| {
                matches!(key.as_ref(), "utm_source" | "utm_campaign" | "utm_content")
            })
        {
            return None;
        }
        url.set_query(None);
    }
    (url.scheme() == "https"
        && url.host_str() == Some(host)
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path().starts_with(prefix))
    .then_some(url)
}

fn eligible(page: WikiPage, kind: MediaKind) -> Option<EligibleMedia> {
    let id = page.pageid.filter(|id| *id != 0)?;
    if page.ns != Some(6) || page.missing || page.invalid {
        return None;
    }
    let info = page.imageinfo.into_iter().next()?;
    if info.mime.as_deref() != Some(kind.mime()) {
        return None;
    }
    let metadata = |key: &str| info.extmetadata.get(key).and_then(|v| v.get("value"));
    let text = |key: &str| metadata(key).and_then(Value::as_str);
    if text("AttributionRequired") != Some("false")
        || metadata("Restrictions").is_some_and(|value| {
            value.as_str() != Some("") && !value.as_array().is_some_and(Vec::is_empty)
        })
        || text("NonFree").is_some_and(|value| value != "false")
        || text("DeletionReason").is_some_and(|value| !value.is_empty())
    {
        return None;
    }
    let license = match (text("License"), text("LicenseShortName")) {
        (Some("cc0"), Some("CC0")) => "CC0",
        (Some("pd"), Some("Public domain")) => "Public domain",
        _ => return None,
    };
    let (max_bytes, max_dimension) = kind.limits();
    let size = info.size.filter(|&size| (1..=max_bytes).contains(&size))?;
    let width = info
        .width
        .filter(|&width| (1..=max_dimension).contains(&width))?;
    let height = info
        .height
        .filter(|&height| (1..=max_dimension).contains(&height))?;
    let duration = match kind {
        MediaKind::Gif => None,
        MediaKind::Png | MediaKind::Jpeg => {
            if !valid_still_dimensions(width, height) {
                return None;
            }
            None
        }
        MediaKind::Webm => {
            if width * height > MAX_VIDEO_PIXELS {
                return None;
            }
            Some(
                info.duration
                    .filter(|&seconds| seconds > 0.0 && seconds <= MAX_VIDEO_SECONDS)?,
            )
        }
    };
    let revision = info
        .sha1
        .filter(|revision| valid_revision(revision))?
        .to_ascii_lowercase();
    let file_url = restricted_url(
        info.url.as_deref()?,
        "upload.wikimedia.org",
        "/wikipedia/commons/",
        true,
    )?;
    let page_url = restricted_url(
        info.descriptionurl.as_deref()?,
        "commons.wikimedia.org",
        "/wiki/File:",
        false,
    )?;
    let creator = sanitize_plain_text(text("Artist").unwrap_or(""), 180);
    let title = sanitize_plain_text(page.title.as_deref()?.strip_prefix("File:")?, 180);
    if title.is_empty() {
        return None;
    }
    Some(EligibleMedia {
        choice: MediaChoice {
            title,
            size,
            width,
            height,
            duration,
            source: CommonsMediaSource {
                page_id: id,
                revision,
                page_url: page_url.into(),
                license: license.to_owned(),
                creator,
            },
        },
        file_url,
    })
}

async fn pinned_client(url: &Url) -> Result<Client> {
    let host = url.host_str().ok_or(DaemonError::ProviderUnavailable)?;
    let resolved =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host, 443)))
            .await
            .map_err(|_| DaemonError::ProviderUnavailable)?
            .map_err(|_| DaemonError::ProviderUnavailable)?;
    let addresses =
        checked_preview_addresses(resolved).map_err(|_| DaemonError::ProviderUnavailable)?;
    if addresses.is_empty() {
        return Err(DaemonError::ProviderUnavailable);
    }
    Client::builder()
        .user_agent(USER_AGENT)
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addresses)
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|_| DaemonError::ProviderUnavailable)
}

async fn fetch(url: Url, max_bytes: usize, mime: &str) -> Result<Vec<u8>> {
    let client = pinned_client(&url).await?;
    let mut response = client
        .get(url)
        .header(reqwest::header::ACCEPT, mime)
        .send()
        .await
        .map_err(|_| DaemonError::ProviderUnavailable)?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|len| len > max_bytes as u64)
        || response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            != Some(mime)
    {
        return Err(DaemonError::ProviderUnavailable);
    }
    let mut data = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| DaemonError::ProviderUnavailable)?
    {
        if data.len().saturating_add(chunk.len()) > max_bytes {
            return Err(DaemonError::ProviderUnavailable);
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn query_url() -> Result<Url> {
    let mut url = Url::parse(API).map_err(|_| DaemonError::ProviderUnavailable)?;
    url.query_pairs_mut()
        .append_pair("action", "query").append_pair("format", "json").append_pair("formatversion", "2")
        .append_pair("prop", "imageinfo").append_pair("iiprop", "url|size|mime|sha1|extmetadata")
        .append_pair("iiextmetadatafilter", "License|LicenseShortName|AttributionRequired|Restrictions|NonFree|DeletionReason|Artist")
        .append_pair("uselang", "en");
    Ok(url)
}

async fn query(url: Url) -> Result<QueryReply> {
    let data = fetch(url, MAX_JSON_BYTES, "application/json").await?;
    let reply: QueryReply =
        serde_json::from_slice(&data).map_err(|_| DaemonError::ProviderUnavailable)?;
    if reply.error.is_some() {
        return Err(DaemonError::ProviderUnavailable);
    }
    Ok(reply)
}

fn commons_search_url(kind: CommonsSearchKind, query_text: &str, offset: u32) -> Result<Url> {
    let page_size = kind.search_page_size();
    if offset >= page_size * MAX_SEARCH_PAGES {
        return Err(DaemonError::InvalidInput(
            "Commons search offset exceeds the page limit".into(),
        ));
    }
    let mut url = query_url()?;
    let terms = match kind {
        CommonsSearchKind::Video => format!(
            r#"filemime:"video/webm" filesize:<{} {query_text}"#,
            MAX_VIDEO_BYTES / 1024
        ),
        CommonsSearchKind::Image => format!(
            r#"filetype:bitmap -filemime:"image/gif" filesize:<{} {query_text}"#,
            MAX_STILL_BYTES / 1024
        ),
        CommonsSearchKind::Gif => format!("filemime:image/gif {query_text}"),
    };
    url.query_pairs_mut()
        .append_pair("generator", "search")
        .append_pair("gsrnamespace", "6")
        .append_pair("gsrlimit", &page_size.to_string())
        .append_pair("gsroffset", &offset.to_string())
        .append_pair("gsrsearch", &terms);
    Ok(url)
}

fn commons_search_results(reply: QueryReply, kind: CommonsSearchKind, offset: u32) -> Value {
    let next_offset = reply.next_search_offset(kind, offset);
    let mut pages = reply.into_pages();
    pages.sort_by_key(|page| page.index.unwrap_or(u32::MAX));
    let choices: Vec<_> = pages
        .into_iter()
        .take(kind.search_page_size() as usize)
        .filter_map(|page| kind.eligible_page(page))
        .map(|media| media.choice)
        .collect();
    json!({ "choices": choices, "next_offset": next_offset })
}

fn openverse_search_url(
    kind: CommonsSearchKind,
    query_text: &str,
    offset: u32,
) -> Result<(Url, u32)> {
    let extensions = match kind {
        CommonsSearchKind::Gif => "gif",
        CommonsSearchKind::Image => "png,jpg,jpeg",
        CommonsSearchKind::Video => {
            return Err(DaemonError::InvalidInput(
                "Openverse search is available for images and GIFs".into(),
            ));
        }
    };
    let page_size = kind.search_page_size();
    if offset % page_size != 0 || offset >= page_size * MAX_SEARCH_PAGES {
        return Err(DaemonError::InvalidInput(
            "invalid Openverse search offset".into(),
        ));
    }
    let page = offset / page_size + 1;
    let mut url = Url::parse(OPENVERSE_IMAGES).map_err(|_| DaemonError::ProviderUnavailable)?;
    url.query_pairs_mut()
        .append_pair("q", query_text)
        .append_pair("source", "wikimedia")
        .append_pair("extension", extensions)
        .append_pair("license", "cc0,pdm")
        .append_pair("mature", "false")
        .append_pair("page_size", &page_size.to_string())
        .append_pair("page", &page.to_string());
    Ok((url, page))
}

fn openverse_commons_ids(reply: OpenverseReply, page_size: u32) -> Vec<u64> {
    let mut ids = Vec::new();
    for image in reply.results.into_iter().take(page_size as usize) {
        if image.source.as_deref() != Some("wikimedia")
            || !matches!(image.license.as_deref(), Some("cc0" | "pdm"))
            || image.mature == Some(true)
        {
            continue;
        }
        // The catalog gives IDs as links. Only the numeric ID reaches Wikimedia.
        let id = image
            .foreign_landing_url
            .as_deref()
            .and_then(|url| url.strip_prefix(OPENVERSE_COMMONS_PAGE))
            .filter(|id| {
                (1..=20).contains(&id.len()) && id.bytes().all(|byte| byte.is_ascii_digit())
            })
            .and_then(|id| id.parse::<u64>().ok())
            .filter(|id| *id != 0);
        if let Some(id) = id
            && !ids.contains(&id)
        {
            ids.push(id);
        }
    }
    ids
}

fn verified_openverse_choices(
    kind: CommonsSearchKind,
    reply: QueryReply,
    ids: &[u64],
) -> Vec<MediaChoice> {
    let mut by_id: std::collections::BTreeMap<_, _> = reply
        .into_pages()
        .into_iter()
        .filter_map(|page| kind.eligible_page(page))
        .map(|media| (media.choice.source.page_id, media.choice))
        .collect();
    ids.iter().filter_map(|id| by_id.remove(id)).collect()
}

#[cfg(target_os = "linux")]
pub(crate) async fn fetch_gif(url: Url) -> Result<Vec<u8>> {
    let bytes = fetch(url, 8 * 1024 * 1024, "image/gif").await?;
    tokio::task::spawn_blocking(move || {
        validate_gif(&bytes, None)?;
        Ok(bytes)
    })
    .await
    .map_err(|_| DaemonError::ProviderUnavailable)?
}

fn validate_gif(bytes: &[u8], expected: Option<(u32, u32)>) -> Result<()> {
    let invalid = || DaemonError::InvalidInput("unsupported or malformed GIF".into());
    let mut options = gif::DecodeOptions::new();
    options.check_frame_consistency(true);
    options.check_lzw_end_code(true);
    let mut reader = options.read_info(bytes).map_err(|_| invalid())?;
    let (width, height) = (u32::from(reader.width()), u32::from(reader.height()));
    if expected.is_some_and(|size| size != (width, height))
        || width == 0
        || height == 0
        || width > MAX_DIMENSION
        || height > MAX_DIMENSION
    {
        return Err(invalid());
    }
    let mut frames = 0;
    while reader.read_next_frame().map_err(|_| invalid())?.is_some() {
        frames += 1;
        if frames > MAX_FRAMES
            || (frames as u64) * u64::from(width) * u64::from(height) > MAX_PIXELS
        {
            return Err(invalid());
        }
    }
    if frames == 0 {
        return Err(invalid());
    }
    Ok(())
}

fn valid_still_dimensions(width: u32, height: u32) -> bool {
    (1..=MAX_STILL_DIMENSION).contains(&width)
        && (1..=MAX_STILL_DIMENSION).contains(&height)
        && width * height <= MAX_STILL_PIXELS
}

fn invalid_still() -> DaemonError {
    DaemonError::InvalidInput("unsupported or malformed still image".into())
}

fn validate_png(bytes: &[u8], width: u32, height: u32) -> Result<()> {
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_STILL_DECODE_BYTES,
        },
    );
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let header = decoder.read_header_info().map_err(|_| invalid_still())?;
    if (header.width, header.height) != (width, height) || !valid_still_dimensions(width, height) {
        return Err(invalid_still());
    }
    let mut reader = decoder.read_info().map_err(|_| invalid_still())?;
    if reader.info().animation_control.is_some() {
        return Err(invalid_still());
    }
    let size = reader
        .output_buffer_size()
        .filter(|&size| size <= MAX_STILL_DECODE_BYTES)
        .ok_or_else(invalid_still)?;
    let mut pixels = Zeroizing::new(vec![0; size]);
    reader
        .next_frame(&mut pixels)
        .map_err(|_| invalid_still())?;
    reader.finish().map_err(|_| invalid_still())?;
    Ok(())
}

fn validate_jpeg(bytes: &[u8], width: u32, height: u32) -> Result<()> {
    if !valid_still_dimensions(width, height) || !bytes.ends_with(&[0xff, 0xd9]) {
        return Err(invalid_still());
    }
    let bounds = (width as usize, height as usize);
    let options = DecoderOptions::new_safe()
        .set_strict_mode(true)
        .set_max_width(bounds.0)
        .set_max_height(bounds.1)
        .jpeg_set_max_scans(32);
    let mut decoder = zune_jpeg::JpegDecoder::new_with_options(ZCursor::new(bytes), options);
    decoder.decode_headers().map_err(|_| invalid_still())?;
    if decoder.dimensions() != Some(bounds) {
        return Err(invalid_still());
    }
    let size = decoder
        .output_buffer_size()
        .filter(|&size| size <= MAX_STILL_DECODE_BYTES)
        .ok_or_else(invalid_still)?;
    let mut pixels = Zeroizing::new(vec![0; size]);
    decoder
        .decode_into(&mut pixels)
        .map_err(|_| invalid_still())
}

fn commons_title(raw: &str) -> Result<(MediaKind, String)> {
    let invalid =
        || DaemonError::InvalidInput("expected a Commons file link of the requested type".into());
    let url =
        restricted_url(raw, "commons.wikimedia.org", "/wiki/File:", false).ok_or_else(invalid)?;
    let title = percent_decode_segment(url.path().strip_prefix("/wiki/").ok_or_else(invalid)?)?;
    if title.contains(['/', '\\', '|', '?', '#']) || title.chars().any(char::is_control) {
        return Err(invalid());
    }
    Ok((MediaKind::for_title(&title).ok_or_else(invalid)?, title))
}

fn commons_file_title(raw: &str, kind: MediaKind) -> Result<String> {
    let (actual, title) = commons_title(raw)?;
    if actual != kind {
        return Err(DaemonError::InvalidInput(
            "expected a Commons file link of the requested type".into(),
        ));
    }
    Ok(title)
}

/// Normalized local cache key for an eligible Commons file page link.
pub(crate) fn saved_commons_page(raw: &str) -> Result<(MediaKind, String)> {
    let (kind, title) = commons_title(raw)?;
    let mut url = Url::parse("https://commons.wikimedia.org/wiki/").map_err(|_| DaemonError::Io)?;
    url.path_segments_mut()
        .map_err(|()| DaemonError::Io)?
        .pop_if_empty()
        .push(&title.replace(' ', "_"));
    Ok((kind, url.into()))
}

pub(crate) fn saved_commons_source_matches(
    source: &CommonsMediaSource,
    mime: &str,
    bytes: u64,
    kind: MediaKind,
    page_url: &str,
) -> bool {
    mime == kind.mime()
        && (1..=kind.limits().0 as u64).contains(&bytes)
        && source.page_id != 0
        && valid_revision(&source.revision)
        && matches!(source.license.as_str(), "CC0" | "Public domain")
        && saved_commons_page(&source.page_url).is_ok_and(|(_, url)| url == page_url)
}

pub(crate) fn saved_commons_revision_matches(source: &CommonsMediaSource, bytes: &[u8]) -> bool {
    hex::encode(Sha1::digest(bytes)).eq_ignore_ascii_case(&source.revision)
}

// EBML element IDs preserve the VINT marker; size fields exclude it.
fn read_ebml_vint(input: &mut &[u8], id: bool) -> Option<u64> {
    let first = *input.first()?;
    let width = first.leading_zeros() as usize + 1;
    if width > (if id { 4 } else { 8 }) {
        return None;
    }
    let (encoded, rest) = input.split_at_checked(width)?;
    let first_bits = if id {
        u64::from(first)
    } else {
        u64::from(first) & (0xff >> width)
    };
    let value = encoded[1..]
        .iter()
        .fold(first_bits, |value, &byte| value << 8 | u64::from(byte));
    if !id && value == (1_u64 << (7 * width)) - 1 {
        return None;
    }
    *input = rest;
    Some(value)
}

fn webm_header(mut input: &[u8]) -> Option<()> {
    if read_ebml_vint(&mut input, true)? != 0x1a45_dfa3 {
        return None;
    }
    let size = usize::try_from(read_ebml_vint(&mut input, false)?).ok()?;
    if size > 4096 {
        return None;
    }
    let (mut header, mut file) = input.split_at_checked(size)?;
    let mut webm = false;
    while !header.is_empty() {
        let id = read_ebml_vint(&mut header, true)?;
        let size = usize::try_from(read_ebml_vint(&mut header, false)?).ok()?;
        let (field, rest) = header.split_at_checked(size)?;
        if id == 0x4282 {
            if webm || field != b"webm" {
                return None;
            }
            webm = true;
        }
        header = rest;
    }
    (webm && read_ebml_vint(&mut file, true)? == 0x1853_8067 && !file.is_empty()).then_some(())
}

fn selected_media(
    pages: Vec<WikiPage>,
    kind: MediaKind,
    request: &CommonsAcquireRequest,
) -> Result<EligibleMedia> {
    pages
        .into_iter()
        .filter_map(|page| eligible(page, kind))
        .find(|media| {
            media.choice.source.page_id == request.page_id
                && media.choice.source.revision == request.revision
        })
        .ok_or_else(|| DaemonError::Conflict("Commons revision or reuse status changed".into()))
}

impl DaemonCore {
    async fn commons_session(&self, contact_id: Option<&str>) -> Result<CommonsSession> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if let Some(contact) = contact_id
            && rt.vault.get_contact(contact)?.is_none()
        {
            return Err(DaemonError::NotFound("DM contact".into()));
        }
        Ok(CommonsSession {
            vault: Arc::downgrade(&rt.vault),
            lifetime: rt.session_lifetime.subscribe(),
        })
    }

    async fn check_commons_session(
        &self,
        session: &CommonsSession,
        contact_id: Option<&str>,
    ) -> Result<()> {
        if !session
            .vault
            .ptr_eq(&self.commons_session(contact_id).await?.vault)
        {
            return Err(DaemonError::VaultLocked);
        }
        Ok(())
    }

    pub(crate) async fn search_commons_media(
        &self,
        request: CommonsSearchRequest,
        kind: CommonsSearchKind,
    ) -> Result<Value> {
        if !request.user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let mut session = self.commons_session(None).await?;
        let query_text = request.query.trim();
        if query_text.is_empty()
            || query_text.len() > 200
            || query_text.chars().any(char::is_control)
        {
            return Err(DaemonError::InvalidInput(
                "expected a search of 1 to 200 bytes".into(),
            ));
        }
        let offset = request.offset.unwrap_or_default();
        let _permit = self
            .commons_requests
            .try_acquire()
            .map_err(|_| DaemonError::ProviderUnavailable)?;
        let results = match request.provider {
            SearchProvider::Wikimedia => {
                let url = commons_search_url(kind, query_text, offset)?;
                let reply = during_vault_session(&mut session.lifetime, query(url)).await?;
                commons_search_results(reply, kind, offset)
            }
            SearchProvider::Openverse => {
                self.search_openverse_media(&mut session, kind, query_text, offset)
                    .await?
            }
        };
        self.check_commons_session(&session, None).await?;
        Ok(results)
    }

    async fn search_openverse_media(
        &self,
        session: &mut CommonsSession,
        kind: CommonsSearchKind,
        query_text: &str,
        offset: u32,
    ) -> Result<Value> {
        let (url, page) = openverse_search_url(kind, query_text, offset)?;
        let bytes = during_vault_session(
            &mut session.lifetime,
            fetch(url, MAX_JSON_BYTES, "application/json"),
        )
        .await?;
        let catalog: OpenverseReply =
            serde_json::from_slice(&bytes).map_err(|_| DaemonError::ProviderUnavailable)?;
        let page_size = kind.search_page_size();
        let next_offset =
            (page < catalog.page_count && page < MAX_SEARCH_PAGES).then_some(offset + page_size);
        let ids = openverse_commons_ids(catalog, page_size);
        if ids.is_empty() {
            return Ok(json!({ "choices": [], "next_offset": next_offset }));
        }
        self.check_commons_session(session, None).await?;
        let mut url = query_url()?;
        let page_ids = ids.iter().map(u64::to_string).collect::<Vec<_>>().join("|");
        url.query_pairs_mut().append_pair("pageids", &page_ids);
        let reply = during_vault_session(&mut session.lifetime, query(url)).await?;
        Ok(
            json!({ "choices": verified_openverse_choices(kind, reply, &ids), "next_offset": next_offset }),
        )
    }

    pub(crate) async fn preview_commons_file(
        &self,
        request: CommonsPreviewRequest,
        kind: MediaKind,
    ) -> Result<Value> {
        if !request.user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let contact = Some(request.contact_id.as_str());
        let mut session = self.commons_session(contact).await?;
        let title = commons_file_title(&request.url, kind)?;
        let _permit = self
            .commons_requests
            .try_acquire()
            .map_err(|_| DaemonError::ProviderUnavailable)?;
        let mut url = query_url()?;
        url.query_pairs_mut().append_pair("titles", &title);
        let choice = during_vault_session(&mut session.lifetime, query(url))
            .await?
            .into_pages()
            .into_iter()
            .find_map(|page| eligible(page, kind))
            .ok_or_else(|| {
                DaemonError::Forbidden(
                    "Commons file does not meet import limits or reuse requirements".into(),
                )
            })?
            .choice;
        self.check_commons_session(&session, contact).await?;
        Ok(json!({ "choice": choice }))
    }

    pub(crate) async fn acquire_commons_file(
        &self,
        request: CommonsAcquireRequest,
        kind: MediaKind,
    ) -> Result<MediaUploadResponse> {
        if !request.user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let contact = Some(request.contact_id.as_str());
        let mut session = self.commons_session(contact).await?;
        if request.page_id == 0 || !valid_revision(&request.revision) {
            return Err(DaemonError::InvalidInput(
                "invalid Commons file selection".into(),
            ));
        }
        let _permit = self
            .commons_requests
            .try_acquire()
            .map_err(|_| DaemonError::ProviderUnavailable)?;
        let mut url = query_url()?;
        url.query_pairs_mut()
            .append_pair("pageids", &request.page_id.to_string());
        let pages = during_vault_session(&mut session.lifetime, query(url))
            .await?
            .into_pages();
        let media = selected_media(pages, kind, &request)?;
        let size = media.choice.size;
        self.store_confirmed_commons_file(
            &session,
            contact,
            kind,
            media.choice,
            fetch(media.file_url, size, kind.mime()),
        )
        .await
    }

    // Use the existing encrypted copies before polling the provider download future.
    async fn store_confirmed_commons_file(
        &self,
        session: &CommonsSession,
        contact: Option<&str>,
        kind: MediaKind,
        choice: MediaChoice,
        download: impl Future<Output = Result<Vec<u8>>>,
    ) -> Result<MediaUploadResponse> {
        let mut lifetime = session.lifetime.clone();
        let _acquisition = during_vault_session(&mut lifetime, async {
            Ok(self.commons_acquisition.lock().await)
        })
        .await?;
        self.check_commons_session(session, contact).await?;
        let plaintext_bytes = choice.size as u64;
        let chunks = plaintext_bytes.div_ceil(MEDIA_CHUNK_BYTES as u64).max(1);
        let reservation = self
            .blockstore
            .reserve_attachment_bytes(plaintext_bytes + chunks * TAG_BYTES as u64)?;
        let data = during_vault_session(&mut lifetime, async {
            let vault = &session.vault;
            if let Some(data) = self
                .saved_commons_bytes(vault, kind, &choice, MediaReadSource::Local)
                .await?
            {
                return Ok(data);
            }
            if !self.client_routers().await.is_empty() {
                let replica =
                    self.saved_commons_bytes(vault, kind, &choice, MediaReadSource::Relay);
                if let Ok(result) = tokio::time::timeout(DEFAULT_IO_TIMEOUT, replica).await
                    && let Some(data) = result?
                {
                    return Ok(data);
                }
            }
            self.check_commons_session(session, contact).await?;
            let data = Zeroizing::new(download.await?);
            if data.len() != choice.size || !saved_commons_revision_matches(&choice.source, &data) {
                return Err(DaemonError::Conflict(
                    "Commons file changed during acquisition".into(),
                ));
            }
            Ok(data)
        })
        .await?;
        let width = choice.width;
        let height = choice.height;
        let data = during_vault_session(&mut lifetime, async move {
            tokio::task::spawn_blocking(move || {
                match kind {
                    MediaKind::Gif => validate_gif(&data, Some((width, height)))?,
                    MediaKind::Png => validate_png(&data, width, height)?,
                    MediaKind::Jpeg => validate_jpeg(&data, width, height)?,
                    MediaKind::Webm => webm_header(&data).ok_or_else(|| {
                        DaemonError::InvalidInput("invalid WebM file header".into())
                    })?,
                }
                Ok(data)
            })
            .await
            .map_err(|_| DaemonError::ProviderUnavailable)?
        })
        .await?;
        self.check_commons_session(session, contact).await?;
        let attachment = self
            .store_media_bytes(
                &session.vault,
                &data,
                MediaDraft {
                    scope: contact.map(|id| (MessageScopeKind::Dm, id)),
                    mime: kind.mime().to_owned(),
                    filename: choice.title,
                    commons_source: Some(choice.source),
                },
                Some(reservation),
            )
            .await?;
        self.check_commons_session(session, contact).await?;
        Ok(attachment)
    }

    async fn saved_commons_bytes(
        &self,
        session: &Weak<VaultDb>,
        kind: MediaKind,
        choice: &MediaChoice,
        read_from: MediaReadSource,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let recent = {
            let guard = self.unlocked.lock().await;
            let rt = guard
                .as_ref()
                .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                .ok_or(DaemonError::VaultLocked)?;
            rt.recent_commons_copies
                .iter()
                .find(|attachment| {
                    attachment.mime == kind.mime()
                        && attachment.commons_source.as_ref().is_some_and(|source| {
                            source.page_id == choice.source.page_id
                                && source.revision == choice.source.revision
                        })
                })
                .cloned()
        };
        if let Some(attachment) = recent
            && let Some(bytes) = self
                .verified_commons_copy(&attachment, choice, read_from)
                .await
        {
            let guard = self.unlocked.lock().await;
            let rt = guard
                .as_ref()
                .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                .ok_or(DaemonError::VaultLocked)?;
            if rt.recent_commons_copies.contains(&attachment) {
                return Ok(Some(bytes));
            }
        }

        let Ok(page_id) = i64::try_from(choice.source.page_id) else {
            return Ok(None);
        };
        let mut after = None;
        loop {
            let (candidates, next) = {
                let guard = self.unlocked.lock().await;
                let rt = guard
                    .as_ref()
                    .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                    .ok_or(DaemonError::VaultLocked)?;
                let rows = rt.vault.list_attachment_inventory_rows(
                    after,
                    COMMONS_CACHE_PAGE,
                    Some(AttachmentInventoryFilter::CommonsRevision {
                        page_id,
                        revision: &choice.source.revision,
                        mime: kind.mime(),
                    }),
                )?;
                let next = (rows.len() == COMMONS_CACHE_PAGE as usize)
                    .then(|| rows.last().map(|row| (row.row_id, row.index)))
                    .flatten();
                let mut candidates = Vec::new();
                for row in rows {
                    match dm_attachment(rt, &row.message_id, row.index as usize) {
                        Ok(source) => candidates.push((row.message_id, row.index as usize, source)),
                        Err(DaemonError::Forbidden(_) | DaemonError::NotFound(_)) => {}
                        Err(err) => return Err(err),
                    }
                }
                (candidates, next)
            };
            for (message_id, index, source) in candidates {
                let Some(bytes) = self
                    .verified_commons_copy(&source.1, choice, read_from)
                    .await
                else {
                    continue;
                };
                let guard = self.unlocked.lock().await;
                let rt = guard
                    .as_ref()
                    .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                    .ok_or(DaemonError::VaultLocked)?;
                match dm_attachment(rt, &message_id, index) {
                    Ok(current) if current == source => return Ok(Some(bytes)),
                    Ok(_) | Err(DaemonError::NotFound(_) | DaemonError::Forbidden(_)) => {}
                    Err(err) => return Err(err),
                }
            }
            if next.is_none() {
                return Ok(None);
            }
            after = next;
        }
    }

    async fn verified_commons_copy(
        &self,
        attachment: &AttachmentRef,
        choice: &MediaChoice,
        source: MediaReadSource,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if attachment.total_bytes != choice.size as u64
            || validate_replica_extent(attachment).is_err()
        {
            return None;
        }
        let bytes = self.read_attachment_bytes(attachment, source).await.ok()?;
        (bytes.len() == choice.size && saved_commons_revision_matches(&choice.source, &bytes))
            .then_some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn commons_holds_quota_before_transfer_and_releases_it_on_lock_or_failure() {
        use std::future::pending;
        use tempfile::tempdir;
        use tokio::sync::Notify;

        use crate::types::{CreateAccountRequest, MediaUploadRequest, PassphraseRequest};
        use crate::{DaemonConfig, DaemonHandle};

        let mut bytes = Vec::new();
        {
            let mut encoder =
                gif::Encoder::new(&mut bytes, 1, 1, &[0, 0, 0, 255, 255, 255]).unwrap();
            encoder
                .write_frame(&gif::Frame::from_indexed_pixels(1, 1, [0], None))
                .unwrap();
        }
        let selected = || MediaChoice {
            title: "Quota fixture.gif".into(),
            size: bytes.len(),
            width: 1,
            height: 1,
            duration: None,
            source: CommonsMediaSource {
                page_id: 41,
                revision: hex::encode(Sha1::digest(&bytes)),
                page_url: "https://commons.wikimedia.org/wiki/File:Quota_fixture.gif".into(),
                license: "CC0".into(),
                creator: "Fixture".into(),
            },
        };
        let directory = tempdir().unwrap();
        let ciphertext_bytes = (bytes.len() + TAG_BYTES) as u64;
        let mut config = DaemonConfig::new(directory.path().join("node"));
        config.media_quota_bytes = ciphertext_bytes;
        let daemon = DaemonHandle::spawn(config).await.unwrap();
        let core = &daemon.core;
        let passphrase = "commons-admission-test";
        core.create_account(CreateAccountRequest {
            alias: "Quota fixture".into(),
            passphrase: passphrase.into(),
            home_domain: None,
        })
        .await
        .unwrap();
        let session = core.commons_session(None).await.unwrap();

        let occupied = core.blockstore.reserve_attachment_bytes(1).unwrap();
        let blocked = core
            .store_confirmed_commons_file(&session, None, MediaKind::Gif, selected(), async {
                panic!("quota refusal must precede polling the download")
            })
            .await;
        assert!(matches!(blocked, Err(DaemonError::MediaStorageFull)));
        drop(occupied);

        let started = Notify::new();
        let transfer =
            core.store_confirmed_commons_file(&session, None, MediaKind::Gif, selected(), async {
                started.notify_one();
                pending().await
            });
        tokio::pin!(transfer);
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::select! {
                _ = started.notified() => {},
                _ = &mut transfer => panic!("the transfer must wait for bytes"),
            }
        })
        .await
        .unwrap();
        assert_eq!(
            core.blockstore.usage_with_reservations().unwrap(),
            (0, ciphertext_bytes)
        );
        let competing = core
            .upload_media(MediaUploadRequest {
                contact_id: None,
                channel_id: None,
                data_b64: "eA==".into(),
                mime: "application/octet-stream".into(),
                filename: "x.bin".into(),
            })
            .await;
        assert!(matches!(competing, Err(DaemonError::MediaStorageFull)));
        core.lock_account().await;
        let cancelled = tokio::time::timeout(Duration::from_secs(1), &mut transfer)
            .await
            .unwrap();
        assert!(matches!(cancelled, Err(DaemonError::VaultLocked)));
        assert_eq!(core.blockstore.usage_with_reservations().unwrap(), (0, 0));

        core.unlock_account(PassphraseRequest {
            passphrase: passphrase.into(),
        })
        .await
        .unwrap();
        let session = core.commons_session(None).await.unwrap();
        let wrong_revision = core
            .store_confirmed_commons_file(&session, None, MediaKind::Gif, selected(), async {
                Ok(vec![0; bytes.len()])
            })
            .await;
        assert!(matches!(wrong_revision, Err(DaemonError::Conflict(_))));
        assert_eq!(core.blockstore.usage_with_reservations().unwrap(), (0, 0));

        let saved = core
            .store_confirmed_commons_file(&session, None, MediaKind::Gif, selected(), async {
                Ok(bytes.clone())
            })
            .await
            .unwrap();
        assert_eq!(saved.attachment.total_bytes, bytes.len() as u64);
        assert_eq!(
            core.blockstore.usage_with_reservations().unwrap(),
            (ciphertext_bytes, 0)
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn confirmed_revision_reuses_local_and_relay_copies_before_downloading() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tempfile::tempdir;

        use crate::service::parse_wbg0_or_hex_32;
        use crate::types::{
            AcceptInviteRequest, CreateAccountRequest, PassphraseRequest, SendDmRequest,
        };
        use crate::{DaemonConfig, DaemonHandle};

        let tmp = tempdir().unwrap();
        let alice = DaemonHandle::spawn(DaemonConfig::new(tmp.path().join("alice")))
            .await
            .unwrap();
        let bob = DaemonHandle::spawn(DaemonConfig::new(tmp.path().join("bob")))
            .await
            .unwrap();
        let mut relay_config = DaemonConfig::new(tmp.path().join("relay"));
        relay_config.relay_enabled = true;
        let relay = DaemonHandle::spawn(relay_config).await.unwrap();
        alice
            .overlay()
            .connect_relay(&relay.peer_spec())
            .await
            .unwrap();
        let passphrase = "commons-cache-test";
        let mut contact_id = String::new();
        for (node, alias) in [(&alice, "Alice"), (&bob, "Bob")] {
            contact_id = node
                .core
                .create_account(CreateAccountRequest {
                    alias: alias.into(),
                    passphrase: passphrase.into(),
                    home_domain: None,
                })
                .await
                .unwrap()
                .account
                .account_id;
        }
        let invite = alice.core.create_invite().await.unwrap();
        bob.core
            .accept_invite(AcceptInviteRequest {
                invite_code: invite.invite_code.clone(),
                alias: None,
            })
            .await
            .unwrap();
        let contact = Some(contact_id.as_str());
        let session = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(session) = alice.core.commons_session(contact).await {
                    break session;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();

        let mut fixture = Vec::new();
        {
            let mut encoder =
                gif::Encoder::new(&mut fixture, 1, 1, &[0, 0, 0, 255, 255, 255]).unwrap();
            encoder
                .write_frame(&gif::Frame {
                    width: 1,
                    height: 1,
                    buffer: std::borrow::Cow::Borrowed(&[0]),
                    ..gif::Frame::default()
                })
                .unwrap();
        }
        let source = CommonsMediaSource {
            page_id: 54,
            revision: hex::encode(Sha1::digest(&fixture)),
            page_url: "https://commons.wikimedia.org/wiki/File:Cache_fixture.gif".into(),
            license: "CC0".into(),
            creator: "Fixture".into(),
        };
        let selected = || MediaChoice {
            title: "Cache fixture.gif".into(),
            size: fixture.len(),
            width: 1,
            height: 1,
            duration: None,
            source: source.clone(),
        };
        let downloads = AtomicUsize::new(0);
        let download = || async {
            downloads.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(fixture.clone())
        };
        let (first, second) = tokio::join!(
            alice.core.store_confirmed_commons_file(
                &session,
                contact,
                MediaKind::Gif,
                selected(),
                download()
            ),
            alice.core.store_confirmed_commons_file(
                &session,
                contact,
                MediaKind::Gif,
                selected(),
                download()
            ),
        );
        let first = first.unwrap();
        assert_eq!(first.replication.replicas_stored, 1);
        let first = first.attachment;
        assert_ne!(first.media_key, second.unwrap().attachment.media_key);
        assert_eq!(downloads.load(Ordering::SeqCst), 1);
        alice
            .core
            .send_dm(
                &contact_id,
                SendDmRequest {
                    body: "Saved GIF".into(),
                    attachments: vec![first.clone()],
                    ..SendDmRequest::default()
                },
            )
            .await
            .unwrap();

        alice.core.lock_account().await;
        alice
            .core
            .unlock_account(PassphraseRequest {
                passphrase: passphrase.into(),
            })
            .await
            .unwrap();
        let session = alice.core.commons_session(contact).await.unwrap();
        let restored = alice
            .core
            .store_confirmed_commons_file(&session, contact, MediaKind::Gif, selected(), download())
            .await
            .unwrap()
            .attachment;
        assert_eq!(downloads.load(Ordering::SeqCst), 1);
        assert_ne!(first.media_key, restored.media_key);
        for missing in [&first, &restored] {
            alice
                .core
                .blockstore
                .delete_verified_blob(&parse_wbg0_or_hex_32(&missing.blob_cid).unwrap())
                .unwrap();
        }

        // Reopen the vault to leave the saved DM as the source of the relay capability.
        alice.core.lock_account().await;
        alice
            .core
            .unlock_account(PassphraseRequest {
                passphrase: passphrase.into(),
            })
            .await
            .unwrap();
        let session = alice.core.commons_session(contact).await.unwrap();
        let relay_copy = alice
            .core
            .store_confirmed_commons_file(&session, contact, MediaKind::Gif, selected(), download())
            .await
            .unwrap()
            .attachment;
        assert_eq!(downloads.load(Ordering::SeqCst), 1);
        assert_ne!(first.media_key, relay_copy.media_key);
        assert_eq!(
            alice
                .core
                .blockstore
                .verified_blob_size(&parse_wbg0_or_hex_32(&first.blob_cid).unwrap())
                .unwrap(),
            None
        );
        relay.shutdown().await;
        tokio::time::timeout(Duration::from_secs(3), async {
            while !alice.overlay().relay_peers().await.is_empty() {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("the stopped relay should leave the active peer list");
        alice
            .core
            .blockstore
            .delete_verified_blob(&parse_wbg0_or_hex_32(&relay_copy.blob_cid).unwrap())
            .unwrap();

        let wrong_bytes = vec![0x51; fixture.len()];
        let mut wrong = alice
            .core
            .store_media_bytes(
                &session.vault,
                &wrong_bytes,
                MediaDraft {
                    scope: None,
                    mime: "image/gif".into(),
                    filename: "Wrong.gif".into(),
                    commons_source: None,
                },
                None,
            )
            .await
            .unwrap()
            .attachment;
        wrong.commons_source = Some(source.clone());
        alice
            .core
            .send_dm(
                &contact_id,
                SendDmRequest {
                    body: "A copy with mismatched bytes".into(),
                    attachments: vec![wrong],
                    ..SendDmRequest::default()
                },
            )
            .await
            .unwrap();
        let replacement = alice
            .core
            .store_confirmed_commons_file(&session, contact, MediaKind::Gif, selected(), download())
            .await
            .unwrap();
        assert_eq!(downloads.load(Ordering::SeqCst), 2);
        assert_eq!(
            replacement
                .attachment
                .commons_source
                .as_ref()
                .unwrap()
                .revision,
            source.revision
        );
        assert_eq!(
            &*alice
                .core
                .read_attachment_bytes(&replacement.attachment, MediaReadSource::Local)
                .await
                .unwrap(),
            &fixture
        );
        alice.shutdown().await;
        bob.shutdown().await;
    }

    #[test]
    fn commons_metadata_requires_a_known_license_and_pinned_https_hosts() {
        let mut page = json!({
            "pageid": 41, "ns": 6, "title": "File:Fixture.gif",
            "imageinfo": [{
                "mime": "image/gif", "url": "https://upload.wikimedia.org/wikipedia/commons/a/ab/Fixture.gif?utm_source=commons.wikimedia.org",
                "descriptionurl": "https://commons.wikimedia.org/wiki/File:Fixture.gif",
                "sha1": "0123456789abcdef0123456789abcdef01234567", "size": 42, "width": 1, "height": 1,
                "extmetadata": {
                    "License": {"value": "cc0"}, "LicenseShortName": {"value": "CC0"},
                    "AttributionRequired": {"value": "false"}, "Restrictions": {"value": ""},
                    "Artist": {"value": "<a>Creator</a>"}
                }
            }]
        });
        let decode = |value: &Value| {
            eligible(
                serde_json::from_value(value.clone()).unwrap(),
                MediaKind::Gif,
            )
        };
        let result = decode(&page).unwrap();
        assert_eq!(result.choice.source.license, "CC0");
        assert_eq!(result.choice.source.creator, "Creator");
        assert!(result.file_url.query().is_none());
        page["imageinfo"][0]["extmetadata"]["Restrictions"]["value"] = json!(["trademark"]);
        assert!(decode(&page).is_none());
        page["imageinfo"][0]["extmetadata"]["Restrictions"]["value"] = json!("");
        page["imageinfo"][0]["extmetadata"]["AttributionRequired"]["value"] = json!("true");
        assert!(decode(&page).is_none());
        page["imageinfo"][0]["extmetadata"]["AttributionRequired"]["value"] = json!("false");
        page["imageinfo"][0]["url"] =
            json!("https://upload.wikimedia.org@127.0.0.1/wikipedia/commons/Fixture.gif");
        assert!(decode(&page).is_none());
    }

    #[test]
    fn commons_preview_accepts_only_commons_file_links_of_the_requested_type() {
        assert_eq!(
            commons_file_title(
                "https://commons.wikimedia.org/wiki/File:Fixture%20Video.webm",
                MediaKind::Webm,
            )
            .unwrap(),
            "File:Fixture Video.webm"
        );
        assert_eq!(
            commons_file_title(
                "https://commons.wikimedia.org/wiki/File:Fixture%20Image.GIF",
                MediaKind::Gif,
            )
            .unwrap(),
            "File:Fixture Image.GIF"
        );
        for url in [
            "https://commons.wikimedia.org.example/wiki/File:Fixture.webm",
            "https://commons.wikimedia.org/wiki/File:Fixture.webm?key=secret",
            "https://commons.wikimedia.org/wiki/File:One.webm%7CFile:Two.webm",
            "https://commons.wikimedia.org/wiki/File:Fixture.gif",
        ] {
            assert!(commons_file_title(url, MediaKind::Webm).is_err());
        }
        for url in [
            "https://commons.wikimedia.org/wiki/File:Fixture.gif?private=true",
            "https://commons.wikimedia.org/wiki/File:One.gif%7CFile:Two.gif",
            "https://commons.wikimedia.org/wiki/File:Fixture.webm",
            "https://upload.wikimedia.org/wiki/File:Fixture.gif",
        ] {
            assert!(commons_file_title(url, MediaKind::Gif).is_err());
        }
    }

    #[test]
    fn openverse_search_requires_a_catalog_id_and_independent_commons_eligibility() {
        let record = |url: &str, source: &str, license: &str, mature: bool| {
            json!({
                "foreign_landing_url": url, "source": source, "license": license, "mature": mature,
                "url": "https://untrusted.example/ignored.gif",
                "thumbnail": "https://untrusted.example/ignored.jpg",
            })
        };
        let catalog: OpenverseReply = serde_json::from_value(json!({
            "page_count": 5,
            "results": [
                record("https://commons.wikimedia.org/w/index.php?curid=43", "wikimedia", "pdm", false),
                record("https://commons.wikimedia.org/w/index.php?curid=42", "wikimedia", "cc0", false),
                record("https://commons.wikimedia.org/w/index.php?curid=42", "wikimedia", "cc0", false),
                record("https://commons.wikimedia.org/w/index.php?curid=44", "wikimedia", "cc0", false),
                record("https://commons.wikimedia.org/w/index.php?curid=45", "wikimedia", "cc0", false),
                record("https://commons.wikimedia.org/w/index.php?curid=89&redirect=1", "wikimedia", "cc0", false),
                record("https://commons.wikimedia.org.example/w/index.php?curid=90", "wikimedia", "cc0", false),
                record("https://commons.wikimedia.org/w/index.php?curid=91", "flickr", "cc0", false),
                record("https://commons.wikimedia.org/w/index.php?curid=92", "wikimedia", "by-sa", false),
                record("https://commons.wikimedia.org/w/index.php?curid=93", "wikimedia", "cc0", true),
            ],
        })).unwrap();
        let ids = openverse_commons_ids(catalog, CommonsSearchKind::Gif.search_page_size());
        assert_eq!(ids, [43, 42, 44, 45]);
        let page = |id, name: &str, mime: &str, attribution| {
            json!({
                "pageid": id, "ns": 6, "title": format!("File:{name}"),
                "imageinfo": [{
                    "mime": mime,
                    "url": format!("https://upload.wikimedia.org/wikipedia/commons/a/ab/{name}"),
                    "descriptionurl": format!("https://commons.wikimedia.org/wiki/File:{name}"),
                    "sha1": "0123456789abcdef0123456789abcdef01234567", "size": 32, "width": 1, "height": 1,
                    "extmetadata": {
                        "License": {"value":"cc0"}, "LicenseShortName": {"value":"CC0"},
                        "AttributionRequired": {"value": attribution}
                    }
                }]
            })
        };
        let gif_reply = serde_json::from_value::<QueryReply>(json!({
            "query": {"pages": [
                page(42, "Fixture.gif", "image/gif", "false"), {"pageid": 45, "missing": true},
                page(43, "Fixture.gif", "image/gif", "false"),
                page(44, "Fixture.gif", "image/gif", "true"),
                page(99, "Fixture.gif", "image/gif", "false"),
            ]}
        }))
        .unwrap();
        let matches = verified_openverse_choices(CommonsSearchKind::Gif, gif_reply, &ids);
        assert_eq!(
            matches
                .iter()
                .map(|entry| entry.source.page_id)
                .collect::<Vec<_>>(),
            [43, 42]
        );
        assert!(matches.iter().all(|entry| entry.source.license == "CC0"));

        let image_reply = serde_json::from_value::<QueryReply>(json!({
            "query": {"pages": [
                page(42, "Survey.jpeg", "image/jpeg", "false"),
                page(43, "Map.png", "image/png", "false"),
                page(44, "Not a still.gif", "image/gif", "false"),
                page(45, "Needs-credit.png", "image/png", "true"),
                page(99, "Not-in-catalog.jpg", "image/jpeg", "false"),
            ]}
        }))
        .unwrap();
        let matches = verified_openverse_choices(CommonsSearchKind::Image, image_reply, &ids);
        assert_eq!(
            matches
                .iter()
                .map(|entry| (entry.source.page_id, entry.source.license.as_str()))
                .collect::<Vec<_>>(),
            [(43, "CC0"), (42, "CC0")]
        );

        for (kind, extension) in [
            (CommonsSearchKind::Gif, "gif"),
            (CommonsSearchKind::Image, "png,jpg,jpeg"),
        ] {
            let (url, page) = openverse_search_url(kind, "space & sky", 12).unwrap();
            assert_eq!(page, 2);
            assert_eq!(url.as_str().split_once('?').unwrap().0, OPENVERSE_IMAGES);
            let params: std::collections::BTreeMap<_, _> = url.query_pairs().collect();
            assert_eq!(params["q"], "space & sky");
            assert_eq!(params["extension"], extension);
            assert_eq!(params["source"], "wikimedia");
            assert_eq!(params["license"], "cc0,pdm");
            assert_eq!(params["page"], "2");
            assert!(openverse_search_url(kind, "space", 13).is_err());
            assert!(openverse_search_url(kind, "space", 60).is_err());
        }
        assert!(openverse_search_url(CommonsSearchKind::Video, "space", 0).is_err());
    }

    #[test]
    fn commons_search_continues_past_a_filtered_page_within_the_offset_limit() {
        let reply = |next| {
            serde_json::from_value::<QueryReply>(json!({
                "continue": {"gsroffset": next, "continue": "gsroffset||"},
                "query": {"pages": [{"pageid": 42, "ns": 6, "title": "File:No metadata.gif"}]}
            }))
            .unwrap()
        };
        assert_eq!(
            commons_search_results(reply(12), CommonsSearchKind::Gif, 0),
            json!({"choices": [], "next_offset": 12})
        );
        assert_eq!(
            reply(12).next_search_offset(CommonsSearchKind::Gif, 12),
            None
        );
        assert_eq!(
            reply(12).next_search_offset(CommonsSearchKind::Gif, 24),
            None
        );
        assert_eq!(
            reply(60).next_search_offset(CommonsSearchKind::Gif, 48),
            None
        );
        assert!(commons_search_url(CommonsSearchKind::Gif, "cats", 60).is_err());
        let next = commons_search_url(CommonsSearchKind::Gif, "cats & dogs", 12).unwrap();
        let params: std::collections::BTreeMap<_, _> = next.query_pairs().collect();
        assert_eq!(params["gsroffset"], "12");
        assert_eq!(params["gsrlimit"], "12");
        assert_eq!(params["gsrsearch"], "filemime:image/gif cats & dogs");
    }

    #[test]
    fn commons_image_search_keeps_only_eligible_png_and_jpeg_pages() {
        let request = commons_search_url(CommonsSearchKind::Image, "reef & sun", 0).unwrap();
        let params: std::collections::BTreeMap<_, _> = request.query_pairs().collect();
        assert_eq!(params["gsrnamespace"], "6");
        assert_eq!(
            params["gsrsearch"],
            r#"filetype:bitmap -filemime:"image/gif" filesize:<8192 reef & sun"#
        );
        let image = |id, name, mime| {
            json!({
                "pageid": id, "ns": 6, "title": format!("File:{name}"),
                "imageinfo": [{
                    "mime": mime,
                    "url": format!("https://upload.wikimedia.org/wikipedia/commons/a/ab/{name}"),
                    "descriptionurl": format!("https://commons.wikimedia.org/wiki/File:{name}"),
                    "sha1": "0123456789abcdef0123456789abcdef01234567",
                    "size": 2048, "width": 640, "height": 480,
                    "extmetadata": {
                        "License": {"value": "cc0"}, "LicenseShortName": {"value": "CC0"},
                        "AttributionRequired": {"value": "false"}, "Restrictions": {"value": ""}
                    }
                }]
            })
        };
        let png = image(1, "Eligible.png", "image/png");
        let jpeg = image(2, "Eligible.JPG", "image/jpeg");
        let unsupported = image(3, "Unsupported.webp", "image/webp");
        let wrong_type = image(4, "Wrong.png", "image/gif");
        let mut restricted = image(5, "Restricted.jpg", "image/jpeg");
        restricted["imageinfo"][0]["extmetadata"]["Restrictions"]["value"] = json!(["trademark"]);
        let mut too_large = image(6, "TooLarge.png", "image/png");
        too_large["imageinfo"][0]["width"] = json!(5000);
        let reply = serde_json::from_value(json!({
            "continue": {"gsroffset": 12},
            "query": {"pages": [png, jpeg, unsupported, wrong_type, restricted, too_large]}
        }))
        .unwrap();
        let results = commons_search_results(reply, CommonsSearchKind::Image, 0);
        let ids: Vec<_> = results["choices"]
            .as_array()
            .unwrap()
            .iter()
            .map(|choice| choice["source"]["page_id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [1, 2]);
        assert_eq!(results["next_offset"], 12);
    }

    #[test]
    fn commons_video_requires_a_bounded_file_and_current_revision() {
        let search_url = commons_search_url(CommonsSearchKind::Video, "space & sky", 0).unwrap();
        assert_eq!(search_url.as_str().split_once('?').unwrap().0, API);
        let search: std::collections::BTreeMap<_, _> = search_url.query_pairs().collect();
        assert_eq!(search["gsrnamespace"], "6");
        assert_eq!(
            search["gsrsearch"],
            r#"filemime:"video/webm" filesize:<16384 space & sky"#
        );
        let mut page = json!({
            "pageid": 42, "ns": 6, "title": "File:Fixture.webm",
            "imageinfo": [{
                "mime": "video/webm", "url": "https://upload.wikimedia.org/wikipedia/commons/a/ab/Fixture.webm",
                "descriptionurl": "https://commons.wikimedia.org/wiki/File:Fixture.webm",
                "sha1": "0123456789abcdef0123456789abcdef01234567", "size": 1024,
                "width": 1920, "height": 1080, "duration": 11.672,
                "extmetadata": {
                    "License": {"value": "cc0"}, "LicenseShortName": {"value": "CC0"},
                    "AttributionRequired": {"value": "false"}, "Restrictions": {"value": ""}
                }
            }]
        });
        let parse = |value: &Value| serde_json::from_value::<WikiPage>(value.clone()).unwrap();
        let mut request = CommonsAcquireRequest {
            contact_id: "fixture".into(),
            page_id: 42,
            revision: "0".repeat(40),
            user_consented: true,
        };
        assert!(matches!(
            selected_media(vec![parse(&page)], MediaKind::Webm, &request),
            Err(DaemonError::Conflict(_))
        ));
        request.revision = page["imageinfo"][0]["sha1"].as_str().unwrap().into();
        assert!(selected_media(vec![parse(&page)], MediaKind::Webm, &request).is_ok());
        for (field, rejected) in [
            ("duration", json!(null)),
            ("duration", json!(181)),
            ("height", json!(1920)),
            ("size", json!(MAX_VIDEO_BYTES + 1)),
        ] {
            let previous = std::mem::replace(&mut page["imageinfo"][0][field], rejected);
            assert!(eligible(parse(&page), MediaKind::Webm).is_none(), "{field}");
            page["imageinfo"][0][field] = previous;
        }
    }

    #[test]
    fn checks_webm_doctype_and_segment_boundary() {
        let mut file = [
            0x1a, 0x45, 0xdf, 0xa3, 0x87, 0x42, 0x82, 0x84, b'w', b'e', b'b', b'm', 0x18, 0x53,
            0x80, 0x67, 0xff,
        ];
        assert!(webm_header(&file).is_some());
        for end in 0..file.len() {
            assert!(webm_header(&file[..end]).is_none());
        }
        file[8] = b'x';
        assert!(webm_header(&file).is_none());
    }

    #[test]
    fn gif_decoder_checks_the_file_and_its_declared_geometry() {
        let mut bytes = Vec::new();
        let palette = [0, 0, 0, 255, 255, 255];
        {
            let mut encoder = gif::Encoder::new(&mut bytes, 1, 1, &palette).unwrap();
            encoder
                .write_frame(&gif::Frame::from_indexed_pixels(1, 1, [0], None))
                .unwrap();
        }
        assert!(validate_gif(&bytes, None).is_ok());
        assert!(validate_gif(&bytes, Some((1, 1))).is_ok());
        assert!(validate_gif(&bytes, Some((2, 1))).is_err());
        assert!(validate_gif(&bytes[..12], None).is_err());
        assert!(validate_gif(b"<svg onload=bad() />", None).is_err());
    }

    #[test]
    fn still_image_decoders_require_bounded_complete_images() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let make_png = |animated| {
            let mut bytes = Vec::new();
            let mut encoder = png::Encoder::new(&mut bytes, 1, 1);
            if animated {
                encoder.set_animated(1, 0).unwrap();
            }
            let mut writer = encoder.write_header().unwrap();
            writer.write_image_data(&[0]).unwrap();
            writer.finish().unwrap();
            bytes
        };
        let png = make_png(false);
        assert!(validate_png(&png, 1, 1).is_ok());
        assert!(validate_png(&png, 2, 1).is_err());
        assert!(validate_png(&png[..png.len() - 12], 1, 1).is_err());
        assert!(validate_png(&make_png(true), 1, 1).is_err());

        // A synthetic 1×1 grayscale JPEG.
        let jpeg = STANDARD
            .decode(concat!(
                "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0a",
                "HBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAA",
                "AAAAAAAAAAAABv/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8APv/Z",
            ))
            .unwrap();
        assert!(validate_jpeg(&jpeg, 1, 1).is_ok());
        assert!(validate_jpeg(&jpeg, 1, 2).is_err());
        assert!(validate_jpeg(&jpeg[..jpeg.len() - 2], 1, 1).is_err());
        assert!(validate_jpeg(&png, 1, 1).is_err());
        assert!(validate_png(&jpeg, 1, 1).is_err());
        assert!(valid_still_dimensions(4096, 1024));
        assert!(!valid_still_dimensions(4096, 1025));
        assert!(!valid_still_dimensions(4097, 1));
    }
}
