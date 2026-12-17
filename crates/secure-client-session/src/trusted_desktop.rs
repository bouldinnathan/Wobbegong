//! Explicit desktop selection under a trusted-desktop assumption, not admission.

use std::{ffi::OsString, fmt};

pub(crate) const DISPLAY_VARIABLE: &str = "WAYLAND_DISPLAY";
const MAX_SOCKET_BYTES: usize = 107;

/// A syntactically bounded absolute Wayland socket name, NOT display authority.
///
/// The embedding launcher must explicitly trust the selected logged-in desktop,
/// compositor, libraries and graphics stack. This value does not open, pin,
/// authenticate or inspect a socket. Path replacement and same-user desktop
/// compromise are outside this profile's protection. Never log the selector.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustedDesktopWaylandV1 {
    path: std::string::String,
}

impl fmt::Debug for TrustedDesktopWaylandV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TrustedDesktopWaylandV1([REDACTED])")
    }
}

/// Content-free selector/environment refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustedDesktopErrorV1;

impl fmt::Display for TrustedDesktopErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("trusted desktop selection refused")
    }
}
impl std::error::Error for TrustedDesktopErrorV1 {}

impl TrustedDesktopWaylandV1 {
    /// Validate a deliberately narrow absolute ASCII socket-path syntax.
    /// No filesystem lookup, normalization, environment fallback or authorization.
    /// # Errors
    /// Refuses overlong, relative, empty, non-ASCII, control, dot-component and
    /// noncanonical separator inputs before allocating retained path storage.
    pub fn new(path: &str) -> Result<Self, TrustedDesktopErrorV1> {
        if path.len() > MAX_SOCKET_BYTES
            || !path.starts_with('/')
            || path[1..].split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || !part.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
                    })
            })
        {
            return Err(TrustedDesktopErrorV1);
        }
        Ok(Self { path: path.into() })
    }

    /// Borrow the validated selector for explicit local launch/display selection.
    /// This is not an authenticated endpoint or safe log field.
    #[must_use]
    pub fn socket_path(&self) -> &str {
        &self.path
    }

    /// Read the dedicated renderer's exact one-variable launch environment.
    /// This is not a discovery API for an ordinary desktop/parent environment.
    /// # Errors
    /// Refuses missing, duplicate, additional, non-Unicode or malformed entries.
    pub fn from_renderer_environment() -> Result<Self, TrustedDesktopErrorV1> {
        parse_environment(std::env::vars_os())
    }
}

fn parse_environment(
    entries: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<TrustedDesktopWaylandV1, TrustedDesktopErrorV1> {
    let mut entries = entries.into_iter();
    let (name, value) = entries.next().ok_or(TrustedDesktopErrorV1)?;
    if name != DISPLAY_VARIABLE || entries.next().is_some() {
        return Err(TrustedDesktopErrorV1);
    }
    TrustedDesktopWaylandV1::new(value.to_str().ok_or(TrustedDesktopErrorV1)?)
}

#[cfg(test)]
#[path = "trusted_desktop_tests.rs"]
mod tests;
