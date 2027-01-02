//! Consent-gated, SSRF-hardened link unfurling (`POST /api/v1/embeds/unfurl`).
//!
//! Enforces two non-negotiable invariants:
//! 1. **Explicit Consent Gate**: `user_consented == false` immediately returns `403 Forbidden`
//!    (`DaemonError::ConsentRequired`) without performing any DNS lookup or socket I/O.
//! 2. **Remote fetches** use HTTPS with certificate validation, a checked and
//!    pinned destination, and bounded response reads. HTTP cards are local.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Client, ClientBuilder, Url, header, redirect};
use tokio::net::lookup_host;
use tokio::time::timeout;

use crate::error::{DaemonError, Result};
use crate::types::{EmbedPreview, UnfurlRequest, UnfurlResponse};

const MAX_URL_LEN: usize = 2048;
const MAX_UNFURL_READ_BYTES: usize = 32 * 1024;
const MAX_UNFURL_ADDRESSES: usize = 32;
const UNFURL_DNS_TIMEOUT: Duration = Duration::from_millis(1200);
const UNFURL_FETCH_TIMEOUT: Duration = Duration::from_secs(3);

struct ValidatedPublicUrl {
    url: Url,
    host: String,
    port: u16,
}

// Supply only the addresses checked for this exact origin. In particular there
// is no system resolver fallback if the HTTP stack asks for a different name.
struct PreviewDns {
    host: String,
    addresses: Vec<SocketAddr>,
}

impl Resolve for PreviewDns {
    fn resolve(&self, name: Name) -> Resolving {
        let matches = name.as_str().trim_end_matches('.') == self.host.trim_end_matches('.');
        let addresses = self.addresses.clone();
        Box::pin(async move {
            if !matches {
                return Err(io::Error::other("unexpected preview hostname").into());
            }
            Ok(Box::new(addresses.into_iter()) as Addrs)
        })
    }
}

/// Validates consent and unfurls bounded, HTML-sanitized link metadata.
///
/// # Errors
///
/// Returns [`DaemonError::ConsentRequired`] (`403`) if `!req.user_consented`,
/// [`DaemonError::SsrfBlocked`] (`400`) if the URL targets loopback/private/link-local space,
/// or [`DaemonError::InvalidInput`] (`400`) if the URL is malformed.
pub async fn unfurl_with_consent(req: &UnfurlRequest) -> Result<UnfurlResponse> {
    if !req.user_consented {
        return Err(DaemonError::ConsentRequired);
    }

    let parsed = parse_and_validate_public_url(&req.url)?;
    if crate::youtube::is_youtube_web_host(&parsed.host) {
        return Err(DaemonError::Forbidden("use YouTube link options".into()));
    }

    let mut preview = default_fallback_preview(&parsed);
    if parsed.url.scheme() == "https"
        && let Ok(Ok(resolved)) = timeout(
            UNFURL_DNS_TIMEOUT,
            lookup_host((parsed.host.as_str(), parsed.port)),
        )
        .await
    {
        let addresses = checked_preview_addresses(resolved)?;
        if !addresses.is_empty()
            && let Some(fetched) = try_fetch_https_metadata(&parsed, addresses).await
        {
            preview = fetched;
        }
    }

    Ok(UnfurlResponse {
        url: preview.url.clone(),
        site_name: preview.site_name.clone(),
        title: preview.title.clone(),
        description: preview.description.clone(),
        embed: preview,
    })
}

pub(crate) fn checked_preview_addresses(
    addresses: impl IntoIterator<Item = SocketAddr>,
) -> Result<Vec<SocketAddr>> {
    let addresses: Vec<_> = addresses
        .into_iter()
        .take(MAX_UNFURL_ADDRESSES + 1)
        .collect();
    if addresses.len() > MAX_UNFURL_ADDRESSES
        || addresses
            .iter()
            .any(|addr| !is_publicly_routable_ip(addr.ip()))
    {
        return Err(DaemonError::SsrfBlocked(
            "hostname did not resolve to a bounded set of public addresses",
        ));
    }
    Ok(addresses)
}

#[cfg(target_os = "linux")]
fn gif_destination(raw: &str) -> Result<Url> {
    let invalid = || DaemonError::InvalidInput("expected a direct Tenor or GIPHY GIF link".into());
    if raw.len() > 512 {
        return Err(invalid());
    }
    let parsed = parse_and_validate_public_url(raw)?;
    let url = parsed.url;
    // Reject even normalized-away ports, fragments and path traversal.
    if url.as_str() != raw
        || url.scheme() != "https"
        || url.port().is_some()
        || url.query().is_some()
    {
        return Err(invalid());
    }
    let token = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    };
    let path = url.path().strip_suffix(".gif").ok_or_else(invalid)?;
    let allowed = match parsed.host.as_str() {
        "media.tenor.com" => path[1..]
            .split_once('/')
            .is_some_and(|(id, name)| token(id) && token(name)),
        "i.giphy.com" | "media.giphy.com" | "media0.giphy.com" | "media1.giphy.com"
        | "media2.giphy.com" | "media3.giphy.com" | "media4.giphy.com" => {
            token(&path[1..])
                || path
                    .strip_prefix("/media/")
                    .and_then(|s| s.strip_suffix("/giphy"))
                    .is_some_and(token)
        }
        _ => false,
    };
    allowed.then_some(url).ok_or_else(invalid)
}

#[cfg(target_os = "linux")]
pub(crate) async fn download_gif(raw: &str) -> Result<(&'static str, Vec<u8>)> {
    let bytes = crate::commons_media::fetch_gif(gif_destination(raw)?).await?;
    Ok(("image/gif", bytes))
}

// Do not resolve a link here. Only the chosen browser may contact its site.
// Require the exact canonical destination reviewed by the user, including
// its fragment. Preview processing normally drops the fragment.
#[cfg(target_os = "linux")]
pub(crate) fn browser_destination(raw: &str) -> bool {
    raw.is_ascii()
        && parse_and_validate_public_url(raw).is_ok_and(|parsed| {
            parsed.host.contains('.')
                && parsed.host.parse::<IpAddr>().is_err()
                && !parsed.host.ends_with(".home.arpa")
                && parsed.host.split('.').all(|part| {
                    !part.is_empty()
                        && part.len() <= 63
                        && !part.starts_with('-')
                        && !part.ends_with('-')
                        && part
                            .bytes()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
                })
                && Url::parse(raw).is_ok_and(|url| url.as_str() == raw)
        })
}

fn parse_and_validate_public_url(raw: &str) -> Result<ValidatedPublicUrl> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN {
        return Err(DaemonError::InvalidInput(
            "URL must be between 1 and 2048 characters".to_string(),
        ));
    }
    if trimmed.contains('\\')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(DaemonError::InvalidInput(
            "URL must not contain whitespace, backslashes, or control characters".to_string(),
        ));
    }

    let (_, rest) = trimmed
        .split_once("://")
        .filter(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
        })
        .ok_or_else(|| {
            DaemonError::InvalidInput("URL scheme must be http:// or https://".into())
        })?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(DaemonError::InvalidInput("missing URL host".to_string()));
    }
    if authority.contains('@') {
        return Err(DaemonError::InvalidInput(
            "credentials in URL authority are forbidden".to_string(),
        ));
    }

    let mut url = Url::parse(trimmed)
        .map_err(|_| DaemonError::InvalidInput("invalid link preview URL".into()))?;
    let host = url
        .host_str()
        .ok_or_else(|| DaemonError::InvalidInput("missing URL host".into()))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url
        .port_or_known_default()
        .filter(|port| *port != 0)
        .ok_or_else(|| DaemonError::InvalidInput("invalid URL port".into()))?;
    validate_static_host_ssrf(&host)?;

    url.set_fragment(None);
    Ok(ValidatedPublicUrl { url, host, port })
}

fn validate_static_host_ssrf(host: &str) -> Result<()> {
    let clean = host.trim_end_matches('.');
    if clean.is_empty() {
        return Err(DaemonError::InvalidInput("empty host".to_string()));
    }
    let last_label = clean.rsplit('.').next().unwrap_or(clean);
    if clean.eq_ignore_ascii_case("localhost")
        || clean.eq_ignore_ascii_case("ip6-localhost")
        || clean.eq_ignore_ascii_case("ip6-loopback")
        || last_label.eq_ignore_ascii_case("localhost")
        || last_label.eq_ignore_ascii_case("local")
        || last_label.eq_ignore_ascii_case("internal")
    {
        return Err(DaemonError::SsrfBlocked(
            "loopback or local hostname blocked",
        ));
    }

    if let Ok(ip) = clean.parse::<IpAddr>() {
        if !is_publicly_routable_ip(ip) {
            return Err(DaemonError::SsrfBlocked(
                "loopback, private, or link-local IP blocked",
            ));
        }
        return Ok(());
    }

    Ok(())
}

/// Returns `true` iff `ip` is globally routable (blocking loopback, RFC 1918, link-local,
/// CGNAT, unique-local, multicast, unspecified, and IPv4-mapped private addresses).
#[must_use]
pub fn is_publicly_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_publicly_routable_ipv4(v4),
        IpAddr::V6(v6) => is_publicly_routable_ipv6(v6),
    }
}

const fn is_publicly_routable_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
    {
        return false;
    }
    // 0.0.0.0/8 ("this" network)
    if o[0] == 0 {
        return false;
    }
    // 100.64.0.0/10 (Carrier-Grade NAT RFC 6598)
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // IETF protocol assignments and the deprecated IPv6 relay anycast range.
    if matches!(o, [192, 0, 0, _] | [192, 88, 99, _]) {
        return false;
    }
    // 198.18.0.0/15 (Benchmarking)
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // 240.0.0.0/4 (Reserved)
    if (o[0] & 0xF0) == 240 {
        return false;
    }
    true
}

fn is_publicly_routable_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_publicly_routable_ipv4(mapped_v4);
    }
    let seg = ip.segments();
    if seg[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        // A DNS64 host may use the well-known prefix for a public IPv4 site.
        let bytes = ip.octets();
        return is_publicly_routable_ipv4(Ipv4Addr::new(
            bytes[12], bytes[13], bytes[14], bytes[15],
        ));
    }
    // Global unicast, excluding special protocol, transition, and documentation ranges.
    seg[0] & 0xe000 == 0x2000
        && seg[0] != 0x2002
        && !(seg[0] == 0x2001 && (seg[1] < 0x0200 || seg[1] == 0x0db8))
        && !(seg[0] == 0x3fff && seg[1] < 0x1000)
}

fn preview_client(parsed: &ValidatedPublicUrl, addresses: Vec<SocketAddr>) -> ClientBuilder {
    Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(redirect::Policy::none())
        .dns_resolver(Arc::new(PreviewDns {
            host: parsed.host.clone(),
            addresses,
        }))
        .timeout(UNFURL_FETCH_TIMEOUT)
        .user_agent("WobbegongPreview/0.1")
}

async fn try_fetch_https_metadata(
    parsed: &ValidatedPublicUrl,
    addresses: Vec<SocketAddr>,
) -> Option<EmbedPreview> {
    let client = preview_client(parsed, addresses).build().ok()?;
    fetch_preview(&client, parsed).await
}

async fn fetch_preview(client: &Client, parsed: &ValidatedPublicUrl) -> Option<EmbedPreview> {
    let mut response = client
        .get(parsed.url.clone())
        .header(header::ACCEPT, "text/html, application/xhtml+xml")
        .send()
        .await
        .ok()?;
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|mime| {
            let mime = mime.trim();
            mime.eq_ignore_ascii_case("text/html")
                || mime.eq_ignore_ascii_case("application/xhtml+xml")
        });
    if !response.status().is_success() || !html {
        return None;
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        let remaining = MAX_UNFURL_READ_BYTES - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if body.len() == MAX_UNFURL_READ_BYTES {
            break;
        }
    }
    let html_body = String::from_utf8_lossy(&body);
    Some(preview_from_html(parsed, &html_body))
}

fn preview_from_html(parsed: &ValidatedPublicUrl, html_body: &str) -> EmbedPreview {
    let title = extract_meta_content(html_body, "og:title")
        .or_else(|| extract_tag_text(html_body, "title"))
        .unwrap_or_else(|| default_title_for(parsed));
    let description = extract_meta_content(html_body, "og:description")
        .or_else(|| extract_meta_content(html_body, "description"))
        .unwrap_or_else(|| "Consented link preview".to_string());
    let site_name =
        extract_meta_content(html_body, "og:site_name").unwrap_or_else(|| parsed.host.clone());

    EmbedPreview {
        url: parsed.url.to_string(),
        site_name: sanitize_plain_text(&site_name, 80),
        title: sanitize_plain_text(&title, 160),
        description: sanitize_plain_text(&description, 280),
    }
}

fn default_fallback_preview(parsed: &ValidatedPublicUrl) -> EmbedPreview {
    EmbedPreview {
        url: parsed.url.to_string(),
        site_name: sanitize_plain_text(&parsed.host, 80),
        title: sanitize_plain_text(&default_title_for(parsed), 160),
        description: if parsed.url.scheme() == "https" {
            "Page details are unavailable.".to_string()
        } else {
            "HTTP link. Preview generated locally.".to_string()
        },
    }
}

fn default_title_for(parsed: &ValidatedPublicUrl) -> String {
    let trimmed_path = parsed.url.path().trim_matches('/');
    if trimmed_path.is_empty() {
        parsed.host.clone()
    } else {
        let tail = trimmed_path.rsplit('/').next().unwrap_or(trimmed_path);
        format!("{} — {}", parsed.host, tail)
    }
}

fn extract_tag_text(html: &str, tag: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let start_tag = lower.find(&open_pat)?;
    let after_open = html.get(start_tag..)?.find('>')? + start_tag + 1;
    let end_rel = lower.get(after_open..)?.find(&close_pat)?;
    let raw = html.get(after_open..after_open + end_rel)?;
    let cleaned = sanitize_plain_text(raw, 160);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

fn extract_meta_content(html: &str, name_or_prop: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let needle = name_or_prop.to_ascii_lowercase();
    let mut cursor = 0usize;
    while let Some(rel) = lower.get(cursor..)?.find("<meta") {
        let start = cursor + rel;
        let Some(end_rel) = lower.get(start..)?.find('>') else {
            break;
        };
        let tag_slice = html.get(start..=(start + end_rel))?;
        let tag_lower = &lower[start..=(start + end_rel)];
        if tag_lower.contains(&needle)
            && let Some(val) = extract_attr_value(tag_slice, "content")
        {
            let cleaned = sanitize_plain_text(&val, 280);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
        cursor = start + end_rel + 1;
    }
    None
}

fn extract_attr_value(tag: &str, attr: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let double_quoted = format!("{attr}=\"");
    if let Some(idx) = lower.find(&double_quoted) {
        let rest = tag.get(idx + double_quoted.len()..)?;
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    let single_quoted = format!("{attr}='");
    if let Some(idx) = lower.find(&single_quoted) {
        let rest = tag.get(idx + single_quoted.len()..)?;
        let end = rest.find('\'')?;
        return Some(rest[..end].to_string());
    }
    None
}

/// Strips HTML tags, decodes common entities, collapses whitespace, and bounds character length.
#[must_use]
pub fn sanitize_plain_text(input: &str, max_chars: usize) -> String {
    let mut stripped = String::with_capacity(input.len().min(max_chars * 2));
    let mut inside_tag = false;
    for ch in input.chars() {
        if ch == '<' {
            inside_tag = true;
            stripped.push(' ');
            continue;
        }
        if ch == '>' {
            inside_tag = false;
            stripped.push(' ');
            continue;
        }
        if !inside_tag && !ch.is_control() {
            stripped.push(ch);
        } else if !inside_tag && ch.is_whitespace() {
            stripped.push(' ');
        }
    }
    let decoded = stripped
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    // Ensure decoded entities never reintroduce raw angle brackets.
    let safe: String = decoded
        .chars()
        .filter(|&c| c != '<' && c != '>' && !c.is_control())
        .collect();
    let collapsed = safe.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_gif_requires_a_canonical_direct_link() {
        for raw in [
            "https://media.tenor.com/a_B-1/hello-world.gif",
            "https://media.giphy.com/media/Ab1/giphy.gif",
            "https://media4.giphy.com/media/Ab1/giphy.gif",
            "https://i.giphy.com/Ab1.gif",
        ] {
            assert_eq!(gif_destination(raw).unwrap().as_str(), raw);
        }
        for raw in [
            "http://i.giphy.com/Ab1.gif",
            "https://i.giphy.com:443/Ab1.gif",
            "https://i.giphy.com:444/Ab1.gif",
            "https://user@i.giphy.com/Ab1.gif",
            "https://i.giphy.com/Ab1.gif?key=a",
            "https://i.giphy.com/Ab1.gif#token",
            "https://media5.giphy.com/media/Ab1/giphy.gif",
            "https://media.tenor.com.example.com/abc/x.gif",
            "https://media.tenor.com/abc/../abc/x.gif",
            "https://media.tenor.com/abc/%2f.gif",
            "https://media.tenor.com/abc/.gif",
            "https://media.tenor.com/abc/x.mp4",
        ] {
            assert!(gif_destination(raw).is_err());
        }
        assert!(gif_destination(&format!("https://i.giphy.com/{}.gif", "a".repeat(512))).is_err());
    }

    #[test]
    fn preview_addresses_exclude_special_use_ranges() {
        #[cfg(target_os = "linux")]
        {
            assert!(browser_destination("https://example.org/read?q=1#here"));
            for raw in [
                "https://bob@example.org/",
                "https://localhost/",
                "http://router.local/",
                "http://127.1/",
                "http://10.0.0.1/",
                "file:///home/test/",
                "javascript:alert(1)",
                "https://example.org/\n--help",
            ] {
                assert!(!browser_destination(raw));
            }
        }
        for address in [
            "127.0.0.1",
            "192.0.2.1",
            "fe80::1",
            "2001:db8::1",
            "3fff::1",
            "fc00::1",
        ] {
            assert!(!is_publicly_routable_ip(address.parse().unwrap()));
        }
        let public: SocketAddr = "8.8.8.8:443".parse().unwrap();
        let private = "127.0.0.1:443".parse().unwrap();
        assert_eq!(checked_preview_addresses([public]).unwrap(), vec![public]);
        assert!(checked_preview_addresses([public, private]).is_err());
        assert!(checked_preview_addresses([public; MAX_UNFURL_ADDRESSES + 1]).is_err());
    }

    #[tokio::test]
    async fn preview_reads_tls_metadata_and_leaves_redirects_unfollowed() {
        let host = "preview.example.invalid";
        let trusted = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        let der = trusted.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(trusted.signing_key.serialize_der());
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der.clone()], key.into())
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let parsed = parse_and_validate_public_url(&format!(
            "https://{host}:{}/article?view=full#section",
            address.port()
        ))
        .unwrap();
        // The transport test supplies an isolated endpoint directly after the
        // destination policy, which is exercised separately above.
        let client = preview_client(&parsed, vec![address])
            .add_root_certificate(reqwest::Certificate::from_der(&der).unwrap())
            .build()
            .unwrap();

        let server = tokio::spawn(async move {
            let html = "<html><head><title>Reef &amp; tide</title></head></html>";
            let responses = [
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                    html.len()
                ),
                "HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned(),
            ];
            for response in responses {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(acceptor.accept(tcp).await.unwrap());
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line, "GET /article?view=full HTTP/1.1\r\n");
                loop {
                    line.clear();
                    let read = stream.read_line(&mut line).await.unwrap();
                    assert_ne!(read, 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            assert!(
                timeout(Duration::from_millis(100), listener.accept())
                    .await
                    .is_err()
            );
        });

        let preview = fetch_preview(&client, &parsed).await.unwrap();
        assert_eq!(preview.title, "Reef & tide");
        assert!(preview.url.ends_with("/article?view=full"));
        assert!(fetch_preview(&client, &parsed).await.is_none());
        timeout(UNFURL_FETCH_TIMEOUT, server)
            .await
            .unwrap()
            .unwrap();
    }
}
