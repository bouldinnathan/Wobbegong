//! Pure, explicitly untrusted secure-client command and response syntax.
//!
//! The default build exposes no codec. `command-contract-evidence` opts into a
//! separate experimental command domain, never the existing synthetic stdio
//! protocols. `response-contract-evidence` adds separate response/control/hello
//! grammars, not a protocol-admission state machine. No runtime dispatcher,
//! credentials, clock, OS access, networking,
//! cryptography, key custody or authorization is provided. Parsing cannot make
//! a request trusted. Native and production integration remain unavailable.
//!
//! This crate uses no allocator. Borrowed input and caller-owned output may
//! contain plaintext; their owners must enforce retention, clearing and access.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc = include_str!("../README.md")]

/// Command/response syntax cannot enable a secure client runtime.
pub const SECURE_CLIENT_RUNTIME_ENABLED: bool = false;

#[cfg(feature = "display-bootstrap-v2-evidence")]
pub mod display_bootstrap;

#[cfg(feature = "command-contract-evidence")]
mod codec;
#[cfg(feature = "command-contract-evidence")]
pub mod command;

#[cfg(feature = "command-contract-evidence")]
pub use codec::{decode_canonical_command_v1, encode_command_into_v1, encoded_command_len_v1};

#[cfg(feature = "response-contract-evidence")]
mod contact_operation_views;
#[cfg(feature = "response-contract-evidence")]
pub mod response;
#[cfg(feature = "response-contract-evidence")]
mod response_codec;
#[cfg(feature = "response-contract-evidence")]
mod response_values;
#[cfg(feature = "response-contract-evidence")]
mod response_views;

#[cfg(feature = "response-contract-evidence")]
pub use response_codec::{
    decode_canonical_control_v1, decode_canonical_protocol_hello_v1, decode_canonical_response_v1,
    encode_control_into_v1, encode_protocol_hello_into_v1, encode_response_into_v1,
    encoded_control_len_v1, encoded_protocol_hello_len_v1, encoded_response_len_v1,
};

#[cfg(feature = "renderer-startup-evidence")]
pub use response_codec::renderer_startup;
