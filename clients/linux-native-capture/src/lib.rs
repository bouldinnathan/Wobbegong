//! Experimental local capture transport shared by Linux comparison clients.
//!
//! Callers retain the original core-issued context and native window export,
//! recheck consent before and after publication, and drive the owning `GLib`
//! context until actual transport cleanup completes. No frames are sent.
#![forbid(unsafe_code)]

pub mod host_context;
mod portal_attempt;
mod portal_capture;
#[cfg(test)]
mod portal_pipewire;
mod portal_protocol;
mod portal_transport;

mod portal_frame {
    pub(crate) use candidate_model::capture_frame::*;
}
mod portal_owner {
    pub(crate) use candidate_model::capture_owner::*;
}

pub use candidate_model::{capture_frame as frame, capture_owner as owner};
pub use portal_attempt::Attempt;
pub use portal_protocol::checked;
pub use portal_transport::Failure;

#[cfg(any(test, feature = "test-fixtures"))]
pub use portal_protocol::tests::Fixture;
