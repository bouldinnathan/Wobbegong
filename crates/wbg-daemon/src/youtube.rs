//! Recognize YouTube links locally to bind playback sync to a specific message.

use reqwest::Url;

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

#[cfg(test)]
mod tests {
    use super::*;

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
