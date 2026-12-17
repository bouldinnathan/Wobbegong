//! Bounded packed-frame storage for the granted-connection capture adapter.
//! A view borrows one slot; it cannot outlive replacement or revocation.
#![forbid(unsafe_code)]

pub const MAX_DIMENSION: u32 = 4096;
pub const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_MAPPING_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Bgra,
    Bgrx,
    Rgba,
    Rgbx,
}

#[derive(Clone, Copy)]
pub struct Layout {
    pub width: u32,
    pub height: u32,
    pub format: Format,
    pub offset: u32,
    pub size: u32,
    pub stride: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidLayout,
    Allocation,
    Revoked,
}

/// No Debug/serialization implementation: pixels must not enter diagnostics.
pub struct Frame<'a> {
    pub width: u32,
    pub height: u32,
    pub format: Format,
    pub pixels: &'a [u8],
}

#[derive(Default)]
pub struct Slot {
    pixels: Vec<u8>,
    revoked: bool,
    shape: Option<(u32, u32, Format)>,
}

impl Slot {
    /// Retires this slot permanently. A new authorization needs a new slot.
    pub fn revoke(&mut self) {
        self.pixels.fill(0);
        self.pixels.clear();
        self.revoked = true;
        self.shape = None;
    }

    /// Copies active rows only, excluding padding and bytes outside the chunk.
    /// The caller supplies its original lifetime/consent guard, not a new clock.
    /// Guard rejection prevents publication and permanently retires the slot.
    ///
    /// # Errors
    /// Refuses invalid or oversized layouts, allocation failure, and revoked
    /// consent at either guard. Every refusal permanently retires this slot.
    pub fn update(
        &mut self,
        data: &[u8],
        layout: Layout,
        guard: &mut impl FnMut() -> bool,
    ) -> Result<Frame<'_>, Error> {
        if self.revoked || !guard() {
            self.revoke();
            return Err(Error::Revoked);
        }
        // Invalidate old pixels before admitting replacement metadata.
        self.pixels.fill(0);
        self.pixels.clear();
        self.shape = None;
        let result = self.copy_rows(data, layout);
        // Always run the closing guard, including malformed-frame refusal.
        let current = guard();
        if !current {
            self.revoke();
            return Err(Error::Revoked);
        }
        if let Err(error) = result {
            self.revoke();
            return Err(error);
        }
        self.shape = Some((layout.width, layout.height, layout.format));
        Ok(Frame {
            width: layout.width,
            height: layout.height,
            format: layout.format,
            pixels: &self.pixels,
        })
    }

    #[must_use]
    pub fn current(&self) -> Option<Frame<'_>> {
        let (width, height, format) = self.shape?;
        (!self.revoked).then_some(Frame {
            width,
            height,
            format,
            pixels: &self.pixels,
        })
    }

    fn copy_rows(&mut self, data: &[u8], layout: Layout) -> Result<(), Error> {
        let invalid = Error::InvalidLayout;
        if layout.width == 0
            || layout.height == 0
            || layout.width > MAX_DIMENSION
            || layout.height > MAX_DIMENSION
            || data.len() > MAX_MAPPING_BYTES
        {
            return Err(invalid);
        }
        let width = usize::try_from(layout.width).map_err(|_| invalid)?;
        let height = usize::try_from(layout.height).map_err(|_| invalid)?;
        let stride = usize::try_from(layout.stride).map_err(|_| invalid)?;
        let offset = usize::try_from(layout.offset).map_err(|_| invalid)?;
        let size = usize::try_from(layout.size).map_err(|_| invalid)?;
        let row = width.checked_mul(4).ok_or(invalid)?;
        let packed = row.checked_mul(height).ok_or(invalid)?;
        let span = stride
            .checked_mul(height - 1)
            .and_then(|n| n.checked_add(row))
            .ok_or(invalid)?;
        let end = offset.checked_add(size).ok_or(invalid)?;
        if stride < row
            || packed > MAX_FRAME_BYTES
            || size > MAX_MAPPING_BYTES
            || span > size
            || end > data.len()
        {
            return Err(invalid);
        }
        self.pixels
            .try_reserve_exact(packed)
            .map_err(|_| Error::Allocation)?;
        self.pixels.resize(packed, 0);
        let chunk = data.get(offset..end).ok_or(invalid)?;
        for y in 0..height {
            let start = y.checked_mul(stride).ok_or(invalid)?;
            let end = start.checked_add(row).ok_or(invalid)?;
            let input = chunk.get(start..end).ok_or(invalid)?;
            self.pixels[y * row..(y + 1) * row].copy_from_slice(input);
        }
        Ok(())
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // Best-effort clearing; this is not a secure-erasure guarantee.
        self.revoke();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Layout {
        Layout {
            width: 2,
            height: 2,
            format: Format::Bgrx,
            offset: 3,
            size: 20,
            stride: 12,
        }
    }

    #[test]
    fn copies_only_rows_and_preserves_format() {
        let data: Vec<u8> = (0..30).collect();
        for format in [Format::Bgra, Format::Bgrx, Format::Rgba, Format::Rgbx] {
            let mut slot = Slot::default();
            let mut calls = 0;
            let frame = slot
                .update(&data, Layout { format, ..layout() }, &mut || {
                    calls += 1;
                    true
                })
                .unwrap();
            assert_eq!((frame.width, frame.height), (2, 2));
            assert!(frame.format == format);
            assert_eq!(frame.pixels, [&data[3..11], &data[15..23]].concat());
            assert_eq!(calls, 2);
        }
    }

    #[test]
    fn rejects_malformed_layouts_without_allocating_and_stays_retired() {
        let data = [0; 30];
        let cases = [
            Layout {
                width: 0,
                ..layout()
            },
            Layout {
                height: 0,
                ..layout()
            },
            Layout {
                width: 4097,
                ..layout()
            },
            Layout {
                height: u32::MAX,
                ..layout()
            },
            Layout {
                stride: -12,
                ..layout()
            },
            Layout {
                stride: 7,
                ..layout()
            },
            Layout {
                stride: i32::MAX,
                ..layout()
            },
            Layout {
                offset: u32::MAX,
                ..layout()
            },
            Layout {
                size: u32::MAX,
                ..layout()
            },
            Layout {
                size: 19,
                ..layout()
            },
            Layout {
                offset: 11,
                ..layout()
            },
            Layout {
                width: 4096,
                height: 4096,
                stride: 16384,
                size: 67_108_864,
                offset: 0,
                ..layout()
            },
        ];
        for bad in cases {
            let mut slot = Slot::default();
            let mut calls = 0;
            assert!(matches!(
                slot.update(&data, bad, &mut || {
                    calls += 1;
                    true
                }),
                Err(Error::InvalidLayout)
            ));
            assert_eq!(calls, 2);
            assert_eq!(slot.pixels.capacity(), 0);
            assert!(matches!(
                slot.update(&data, layout(), &mut || true),
                Err(Error::Revoked)
            ));
        }
    }

    #[test]
    fn both_guard_failures_erase_old_or_new_frame() {
        for fail_at in [1, 2] {
            let mut slot = Slot::default();
            slot.update(&[9; 30], layout(), &mut || true).unwrap();
            let mut calls = 0;
            assert!(matches!(
                slot.update(&[7; 30], layout(), &mut || {
                    calls += 1;
                    calls != fail_at
                }),
                Err(Error::Revoked)
            ));
            assert_eq!(slot.pixels, []);
            assert!(slot.revoked);
            assert_eq!(calls, fail_at);
        }
    }

    #[test]
    fn invalid_replacement_cannot_expose_prior_pixels() {
        let mut slot = Slot::default();
        slot.update(&[9; 30], layout(), &mut || true).unwrap();
        assert!(slot.update(&[0; 2], layout(), &mut || true).is_err());
        assert_eq!(slot.pixels, []);
        assert!(slot.revoked);
    }

    #[test]
    fn repeated_replacement_reuses_one_bounded_slot() {
        let mut slot = Slot::default();
        for value in 0..100 {
            let frame = slot.update(&[value; 30], layout(), &mut || true).unwrap();
            assert_eq!(frame.pixels, &[value; 16]);
            assert!(slot.pixels.capacity() <= MAX_FRAME_BYTES);
            assert_eq!(slot.pixels.len(), 16);
        }
    }

    #[test]
    fn closing_guard_has_priority_over_layout_error() {
        let mut slot = Slot::default();
        let mut calls = 0;
        assert!(matches!(
            slot.update(&[], layout(), &mut || {
                calls += 1;
                calls == 1
            }),
            Err(Error::Revoked)
        ));
        assert_eq!(calls, 2);
    }

    #[test]
    fn small_layout_matrix_matches_explicit_pixel_addresses() {
        let data: Vec<u8> = (0..64).collect();
        for width in 1..=3 {
            for height in 1..=3 {
                for stride in 0..=16 {
                    for offset in [0, 1, 7, 63] {
                        for size in [0, 1, 4, 12, 16, 32, 64] {
                            let layout = Layout {
                                width,
                                height,
                                offset,
                                size,
                                stride,
                                ..layout()
                            };
                            let addresses: Vec<usize> = (0..height)
                                .flat_map(|y| {
                                    (0..width * 4).map(move |x| {
                                        (offset + y * u32::try_from(stride).unwrap() + x) as usize
                                    })
                                })
                                .collect();
                            let valid = stride >= i32::try_from(width * 4).unwrap()
                                && offset as usize + size as usize <= data.len()
                                && addresses.iter().all(|&i| i < (offset + size) as usize);
                            let mut slot = Slot::default();
                            match slot.update(&data, layout, &mut || true) {
                                Ok(frame) => {
                                    assert!(valid);
                                    let expected: Vec<u8> =
                                        addresses.iter().map(|&i| data[i]).collect();
                                    assert_eq!(frame.pixels, expected);
                                }
                                Err(error) => {
                                    assert!(!valid);
                                    assert_eq!(error, Error::InvalidLayout);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
