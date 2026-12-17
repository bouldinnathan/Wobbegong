//! Accounting for the fixed GTK reader, independent of any view permission.
use crate::{AttachmentStorageV1, StorageErrorV1, retained::MetadataCharge};
use std::fmt;

/// Fixed backing for one renderer's bounded content projection.
///
/// Holds no content, native owner, display or view. It neither keeps a peer
/// alive nor renews a deadline. The trusted renderer must retain it until all
/// its application-controlled copies and widgets are gone, including after
/// peer/storage closure. Toolkit/OS allocation and verified erasure are outside
/// this accounting; copies may never use a reservation as authorization.
///
/// The fixed reader has four message rows (8192 source bytes each), four peer
/// identities, bounded references, and one temporary escaped-text buffer.
/// The same four rows may show a bounded contact journal, abandonment review or
/// outcome. At most 32 journal names are retained; no extra message rows or
/// growing journal cache is permitted, and the original allowance is unchanged.
/// The allowance covers live/replacement/temporary UTF-8 copies and metadata.
/// The attachment's original data budget and independent control reserve apply.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::GuiContentBackingV1;
/// fn duplicate(value: &GuiContentBackingV1) -> GuiContentBackingV1 { value.clone() }
/// ```
pub struct GuiContentBackingV1 {
    _memory: MetadataCharge,
}
impl GuiContentBackingV1 {
    pub(crate) const LIMIT: usize = 6 * 65_536 + 16 * 1024;

    pub(crate) fn reserve(storage: &mut AttachmentStorageV1) -> Result<Self, StorageErrorV1> {
        Ok(Self {
            _memory: storage.reserve_gui_content_metadata()?,
        })
    }
    /// Fixed maximum for the trusted renderer's combined live application copies.
    /// This number is not a data, display or allocation authorization.
    #[must_use]
    pub const fn limit(&self) -> usize {
        Self::LIMIT
    }
}
impl fmt::Debug for GuiContentBackingV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuiContentBackingV1([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BufferClassV1, StoragePoolV1};
    use std::{format, vec::Vec};

    #[test]
    fn content_charge_survives_actual_storage_and_pool_closure_until_drop() {
        let mut pool = StoragePoolV1::test_isolated();
        let mut storage = pool.attach().unwrap();
        let original = pool.test_usage().0;
        let backing = GuiContentBackingV1::reserve(&mut storage).unwrap();
        assert_eq!(pool.test_usage().0, original + backing.limit());
        storage.close();
        drop(storage);
        pool.close();
        assert_eq!(pool.test_usage().0, original + GuiContentBackingV1::LIMIT);
        assert_eq!(format!("{backing:?}"), "GuiContentBackingV1([REDACTED])");
        drop(backing);
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn content_exhaustion_cannot_borrow_control_capacity_or_leave_a_partial_charge() {
        let mut pool = StoragePoolV1::test_isolated();
        let mut storage = pool.attach().unwrap();
        let mut held = Vec::new();
        while let Ok(value) = storage.capture(BufferClassV1::Data, 65_536, |_| Ok(())) {
            held.push(value);
        }
        let before = pool.test_usage();
        assert!(matches!(
            GuiContentBackingV1::reserve(&mut storage),
            Err(StorageErrorV1::Capacity)
        ));
        assert_eq!(pool.test_usage(), before);
        let control = storage
            .capture(BufferClassV1::Control, 1, |_| Ok(()))
            .unwrap();
        storage.close();
        drop((storage, held, control));
        assert_eq!(pool.test_usage(), (0, 0));
    }
}
