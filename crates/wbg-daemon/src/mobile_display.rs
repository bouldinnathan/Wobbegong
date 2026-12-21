//! The Android WebView gets a fresh origin at each launch. Keep only its
//! display choices here, separate from browser storage and device permissions.

use std::io::{self, Read};
use std::path::Path;
use std::sync::Mutex;

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::config::{open_private_local_file, write_atomic_0600};
use crate::{DaemonError, Result};

const FILE: &str = "phone-display.json";
const MAX_BYTES: u64 = 512;

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Hours {
    enabled: bool,
    start: String,
    end: String,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Display {
    theme: String,
    accent: String,
    layout: String,
    quiet_hours: Hours,
}

impl Default for Display {
    fn default() -> Self {
        Self {
            theme: "system".into(),
            accent: "default".into(),
            layout: "advanced".into(),
            quiet_hours: Hours {
                enabled: false,
                start: "22:00".into(),
                end: "07:00".into(),
            },
        }
    }
}

fn valid_time(value: &str) -> bool {
    matches!(
        value.as_bytes(),
        [b'0'..=b'1', b'0'..=b'9', b':', b'0'..=b'5', b'0'..=b'9']
            | [b'2', b'0'..=b'3', b':', b'0'..=b'5', b'0'..=b'9']
    )
}

impl Display {
    fn valid(&self) -> bool {
        matches!(
            self.theme.as_str(),
            "system" | "midnight-oled" | "bioluminescent-reef" | "abyssal-slate" | "daylight"
        ) && matches!(self.accent.as_str(), "default" | "iris" | "teal" | "sky")
            && matches!(self.layout.as_str(), "simple" | "advanced")
            && valid_time(&self.quiet_hours.start)
            && valid_time(&self.quiet_hours.end)
            && self.quiet_hours.start != self.quiet_hours.end
    }

    fn load(dir: &Path) -> Result<Self> {
        let file = match open_private_local_file(&dir.join(FILE)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        // An interrupted or malformed setting must not prevent opening chat.
        // A new explicit choice can repair a damaged private regular file.
        Ok(serde_json::from_slice::<Self>(&bytes)
            .ok()
            .filter(|value| bytes.len() as u64 <= MAX_BYTES && value.valid())
            .unwrap_or_default())
    }
}

// Serve only to the authenticated private index. The static theme script
// can apply this allowlisted selection before the stylesheet is painted.
pub(crate) fn index(dir: &Path, html: &str) -> String {
    let prefs = Display::load(dir).unwrap_or_default();
    let json = serde_json::to_vec(&prefs).expect("display contains only strings and a boolean");
    let encoded = base64::engine::general_purpose::STANDARD.encode(json);
    html.replacen(
        "<html ",
        &format!(r#"<html data-phone-display="{encoded}" "#),
        1,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    previous: Display,
    next: Display,
}

pub(crate) async fn save(dir: &Path, change: Change) -> Result<()> {
    if !change.next.valid() || !change.previous.valid() {
        return Err(DaemonError::InvalidInput("invalid display settings".into()));
    }
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || {
        // The engine already owns the profile lease. Serialize the comparison
        // and replacement across simultaneous requests in this process.
        static SAVE: Mutex<()> = Mutex::new(());
        let _guard = SAVE.lock().map_err(|_| DaemonError::Io)?;
        if Display::load(&dir)? != change.previous {
            return Err(DaemonError::Conflict("phone preferences changed".into()));
        }
        write_atomic_0600(&dir.join(FILE), &serde_json::to_vec(&change.next)?)
    })
    .await
    .map_err(|_| DaemonError::Io)?
}
