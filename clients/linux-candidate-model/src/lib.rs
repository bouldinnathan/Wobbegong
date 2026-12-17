//! Shared state transitions for fixed synthetic Linux comparison fixtures.
//!
//! This is not a production client, stable API, or secure account boundary.
//! Frameworks own rendering, event delivery and native cleanup. Core handles
//! remain opaque; view sensitivity never grants authority. No UI types cross
//! this seam, and no real conversation content or credentials are accepted.
#![forbid(unsafe_code)]

pub mod capture_frame;
pub mod capture_owner;
#[cfg(all(target_os = "linux", feature = "linux-diagnostics"))]
pub mod diagnostics_file;
pub mod file_picker_owner;
pub mod model;
pub mod persistence;
