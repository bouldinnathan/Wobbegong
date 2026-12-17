//! Pre-custody admitted credential host; no messaging custody or native admission.
use super::{
    Binding, NativeAuthenticationProgressV1 as PromptProgress, REFUSED, Result,
    abandonment::NativeAbandonmentConsentViewV1,
    array, bootstrap,
    channel::{LinuxAuthenticationPipeOwnerV1 as Transport, TlsLaneV1, TlsQueueResultV1},
    checked,
    clock::Clock,
    prompt::{
        NativeAuthenticationPromptProcessV1, NativePromptAbandonmentConsentV1,
        NativePromptAccountCheckV1,
    },
    take,
};
use std::{
    fmt,
    time::{Duration, Instant},
};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientChildV1, LinuxClientExecutableV1, TrustedDesktopWaylandV1,
};

mod entry;
mod parent;
mod protocol;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
use super::prompt::NativePromptCreationConsentV1;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
use crate::integration_evidence::NativeProfileCreationConsentViewV1;
pub use entry::NativeAuthenticationHostEntryV1;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
pub(super) use parent::HostCreationReceipt;
pub use parent::NativeAuthenticationHostV1;
pub(super) use parent::{HostAbandonmentReceipt, HostReceipt};
use protocol::{Configuration, Control, Operation, Reply};

/// Local host/request progress, never account, human or native authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeAuthenticationHostProgressV1 {
    /// Fixed startup and encrypted configuration remain pending.
    Starting,
    /// The admitted host can accept one fresh bounded request.
    Ready,
    /// One request or its checked child cleanup is pending.
    Pending,
    /// Its once-taken result and complete retirement exchange are available.
    Finished,
}

/// Once-taken outcome of the fixed admitted host, not native operation permission.
/// A checked account still requires exact retained operation/account/source checks
/// and separate explicit user consent. Fixture claims never establish PAM or a human.
pub enum NativeAuthenticationHostOutcomeV1 {
    /// Exact admitted prompt completed and its direct child was reaped successfully.
    Checked(NativePromptAccountCheckV1),
    /// Exact abandonment purpose, account check and explicit trusted prompt action.
    AbandonmentConsented(NativePromptAbandonmentConsentV1),
    /// Exact creation purpose and explicit action from the independently admitted prompt.
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    CreationConsented(NativePromptCreationConsentV1),
    /// Cancelled, expired or refused; no checked account may be consumed.
    Refused,
}
impl fmt::Debug for NativeAuthenticationHostOutcomeV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationHostOutcomeV1([redacted])")
    }
}

fn reject_lane(transport: &mut Transport, lane: TlsLaneV1) -> Result<()> {
    checked(transport.with_application::<()>(lane, |_, _| Err(super::channel::TlsChannelErrorV1)))?;
    Ok(())
}
