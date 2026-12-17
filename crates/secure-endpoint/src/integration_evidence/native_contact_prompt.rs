//! Dedicated comparison process; an observation is not contact trust or a write permit.
use channel::LinuxContactConfirmationPipeOwnerV1 as Transport;
use std::fmt;
use wobbegong_secure_client_channel as channel;

mod bootstrap;
mod clock;
mod entry;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(super) mod invite_time;
mod parent;
mod protocol;
// One shared OS-only module; no PAM worker, password protocol or account authority.
use super::native_prompt_process as process;
pub use entry::NativeContactPromptEntryV1;
pub use parent::{NativeContactComparisonCheckV1, NativeContactPromptProcessV1};
pub use protocol::NativeContactPromptViewV1;

/// Content-free refusal; the parent still owns checked direct-child cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeContactPromptErrorV1;
impl fmt::Display for NativeContactPromptErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("contact comparison prompt unavailable")
    }
}
impl std::error::Error for NativeContactPromptErrorV1 {}
impl From<process::ProcessError> for NativeContactPromptErrorV1 {
    fn from(_: process::ProcessError) -> Self {
        Self
    }
}
type Result<T> = std::result::Result<T, NativeContactPromptErrorV1>;
const REFUSED: NativeContactPromptErrorV1 = NativeContactPromptErrorV1;
fn checked<T, E>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|_| REFUSED)
}

/// Direct-child progress only, never verified-contact or storage authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeContactPromptProgressV1 {
    /// Original bootstrap/TLS startup deadline remains in force.
    Starting,
    /// The admitted prompt may display the exact encrypted comparison.
    Comparing,
    /// A comparison claim arrived; its terminal exchange and exit are pending.
    Retiring,
    /// The exact child exited zero after the complete terminal exchange.
    Reaped,
}

fn reject_lane(transport: &mut Transport, lane: channel::TlsLaneV1) -> Result<()> {
    checked(transport.with_application(lane, |_, _| Err::<(), _>(channel::TlsChannelErrorV1)))?;
    Ok(())
}
