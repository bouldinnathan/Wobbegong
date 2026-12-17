//! Cross-component adversarial tests for the production-disabled secure v1 foundation.
//!
//! This crate contains no activation permit or production implementation. Its
//! integration tests exercise the public seams exactly as downstream callers see them.

#![cfg_attr(not(test), allow(dead_code))]

#[cfg(test)]
mod tests;
