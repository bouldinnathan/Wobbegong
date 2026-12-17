//! Private nonrepeating connection-local names, NOT keys or bearer capabilities.
use super::{CoreSessionErrorV1, Result};
use zeroize::Zeroizing;

// A uniform OS-random starting value avoids intentionally linking attachments.
// Checked increment guarantees no reuse within this owner without an unbounded
// history. Values after the first are predictable: actual table publication,
// current scope and authorization MUST be checked; guessing conveys no authority.
pub(super) struct Tokens {
    next: Option<Zeroizing<[u8; 16]>>,
}
impl Tokens {
    pub(super) fn new() -> Result<Self> {
        Self::from_entropy(|bytes| getrandom::fill(bytes).map_err(|_| CoreSessionErrorV1))
    }
    fn from_entropy(fill: impl FnOnce(&mut [u8; 16]) -> Result<()>) -> Result<Self> {
        let mut bytes = Zeroizing::new([0; 16]);
        fill(&mut bytes)?;
        // A zero draw is not normalized to a deterministic fallback.
        if *bytes == [0; 16] {
            return Err(CoreSessionErrorV1);
        }
        Ok(Self { next: Some(bytes) })
    }
    pub(super) fn issue(&mut self) -> Result<Zeroizing<[u8; 16]>> {
        let current = self.next.take().ok_or(CoreSessionErrorV1)?;
        self.next = u128::from_be_bytes(*current)
            .checked_add(1)
            .map(|next| Zeroizing::new(next.to_be_bytes()));
        Ok(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_reuse_or_wrap_even_after_dropped_identifiers() {
        let mut issuer = Tokens::from_entropy(|bytes| {
            *bytes = (u128::MAX - 2).to_be_bytes();
            Ok(())
        })
        .unwrap();
        assert_eq!(u128::from_be_bytes(*issuer.issue().unwrap()), u128::MAX - 2);
        assert_eq!(u128::from_be_bytes(*issuer.issue().unwrap()), u128::MAX - 1);
        assert_eq!(u128::from_be_bytes(*issuer.issue().unwrap()), u128::MAX);
        assert!(issuer.issue().is_err());
        assert!(issuer.issue().is_err());
    }
    #[test]
    fn zero_and_partial_entropy_failure_have_no_fallback_or_retry() {
        assert!(Tokens::from_entropy(|_| Ok(())).is_err());
        assert!(
            Tokens::from_entropy(|bytes| {
                bytes.fill(7);
                Err(CoreSessionErrorV1)
            })
            .is_err()
        );
    }
}
