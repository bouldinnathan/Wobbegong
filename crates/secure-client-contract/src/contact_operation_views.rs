//! Bounded borrowed historical-operation syntax; not native journal ownership.
use crate::command::{ReferenceKindV1, UntrustedReferenceV1};
use crate::response_values::{
    ContactOperationPhaseV1, ResponseWireErrorCodeV1, ResponseWireErrorV1, Result, relation,
    require,
};
use core::fmt;

/// One historical contact-confirmation candidate, never current pin verification.
#[allow(missing_docs)]
pub struct ContactOperationEntryV1<'a> {
    pub operation: UntrustedReferenceV1<'a>,
    pub ordinal: u8,
    pub peer_identity: &'a [u8; 32],
    pub phase: ContactOperationPhaseV1,
}
enum Source<'a> {
    Values(&'a [ContactOperationEntryV1<'a>]),
    Encoded(&'a [u8], usize),
}
/// At most 32 distinct, ordered operation candidates. Peers may repeat.
/// Internal journal IDs, store anchors and old ceremony contexts are not fields.
pub struct ContactOperationEntriesV1<'a> {
    source: Source<'a>,
}
impl<'a> ContactOperationEntriesV1<'a> {
    /// Borrow literal syntax without issuing references or authorizing recovery.
    /// # Errors
    /// Excess count, wrong kinds, duplicate operations or unordered ordinals.
    pub fn new(values: &'a [ContactOperationEntryV1<'a>]) -> Result<Self> {
        let value = Self {
            source: Source::Values(values),
        };
        value.validate()?;
        Ok(value)
    }
    pub(crate) fn from_encoded(bytes: &'a [u8], count: usize) -> Result<Self> {
        let value = Self {
            source: Source::Encoded(bytes, count),
        };
        value.validate()?;
        Ok(value)
    }
    /// Borrowed entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.source {
            Source::Values(v) => v.len(),
            Source::Encoded(_, n) => n,
        }
    }
    /// Whether the historical page is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Borrow one entry; encoded replay is bounded by 32 items.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<ContactOperationEntryV1<'a>> {
        if index >= self.len() {
            return None;
        }
        match self.source {
            Source::Values(v) => {
                let v = v.get(index)?;
                Some(ContactOperationEntryV1 {
                    operation: UntrustedReferenceV1::new(v.operation.kind(), v.operation.opaque())
                        .ok()?,
                    ordinal: v.ordinal,
                    peer_identity: v.peer_identity,
                    phase: v.phase,
                })
            }
            Source::Encoded(bytes, _) => {
                crate::response_codec::contact_operation_at(bytes, index).ok()
            }
        }
    }
    fn validate(&self) -> Result<()> {
        require(self.len() <= 32)?;
        let mut previous = 0;
        for index in 0..self.len() {
            let value = self
                .get(index)
                .ok_or(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidField))?;
            require(
                value.operation.kind() == ReferenceKindV1::ContactOperation
                    && (1..=32).contains(&value.ordinal)
                    && value.ordinal > previous,
            )?;
            for earlier in 0..index {
                let other = self
                    .get(earlier)
                    .ok_or(ResponseWireErrorV1(ResponseWireErrorCodeV1::InvalidField))?;
                relation(value.operation.opaque() != other.operation.opaque())?;
            }
            previous = value.ordinal;
        }
        Ok(())
    }
}
impl fmt::Debug for ContactOperationEntriesV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ContactOperationEntriesV1([redacted])")
    }
}
