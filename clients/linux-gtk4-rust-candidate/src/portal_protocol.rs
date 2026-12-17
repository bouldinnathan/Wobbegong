//! Shared original-context guard and opt-in native test fixture.
pub(crate) use native_capture::checked;

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use native_capture::Fixture;
}
