// Copyright The pipewire-rs Contributors.
// SPDX-License-Identifier: MIT

pub mod meta;

use std::{convert::TryFrom, fmt::Debug, os::fd::RawFd};

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct DataType(spa_sys::spa_data_type);

#[allow(non_upper_case_globals)]
impl DataType {
    pub const Invalid: Self = Self(spa_sys::SPA_DATA_Invalid);
    /// Pointer to memory, the data field in struct [`Data`] is set.
    pub const MemPtr: Self = Self(spa_sys::SPA_DATA_MemPtr);
    /// Generic fd, `mmap` to get to memory
    pub const MemFd: Self = Self(spa_sys::SPA_DATA_MemFd);
    /// Fd to `dmabuf` memory
    pub const DmaBuf: Self = Self(spa_sys::SPA_DATA_DmaBuf);
    /// Memory is identified with an id
    pub const MemId: Self = Self(spa_sys::SPA_DATA_MemId);

    pub fn from_raw(raw: spa_sys::spa_data_type) -> Self {
        Self(raw)
    }

    pub fn as_raw(&self) -> spa_sys::spa_data_type {
        self.0
    }
}

impl std::fmt::Debug for DataType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = format!(
            "DataType::{}",
            match *self {
                Self::Invalid => "Invalid",
                Self::MemPtr => "MemPtr",
                Self::MemFd => "MemFd",
                Self::DmaBuf => "DmaBuf",
                Self::MemId => "MemId",
                _ => "Unknown",
            }
        );
        f.write_str(&name)
    }
}

bitflags::bitflags! {
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct DataFlags: u32 {
        /// Data is readable
        const READABLE = 1<<0;
        /// Data is writable
        const WRITABLE = 1<<1;
        /// Data pointer can be changed
        const DYNAMIC = 1<<2;
        const READWRITE = Self::READABLE.bits() | Self::WRITABLE.bits();
    }
}

#[repr(transparent)]
pub struct Data(spa_sys::spa_data);

#[cfg(test)]
mod capture_readonly_tests {
    use super::*;

    fn data(pointer: *mut libc::c_void, flags: DataFlags, size: u32) -> Data {
        Data(spa_sys::spa_data {
            type_: spa_sys::SPA_DATA_MemPtr,
            flags: flags.bits(),
            fd: -1,
            mapoffset: 0,
            maxsize: size,
            data: pointer,
            chunk: std::ptr::null_mut(),
        })
    }

    #[test]
    fn permission_matrix_and_mutable_access() {
        for flags in [
            DataFlags::empty(),
            DataFlags::READABLE,
            DataFlags::WRITABLE,
            DataFlags::READWRITE,
        ] {
            let mut bytes = [1_u8, 2, 3, 4];
            let mut plane = data(bytes.as_mut_ptr().cast(), flags, 4);
            assert_eq!(
                plane.data_readonly().is_some(),
                flags.contains(DataFlags::READABLE)
            );
            assert_eq!(plane.data().is_some(), flags.contains(DataFlags::READWRITE));
            if let Some(view) = plane.data() {
                view[0] = 9;
            }
            assert_eq!(
                bytes[0],
                if flags.contains(DataFlags::READWRITE) {
                    9
                } else {
                    1
                }
            );
        }
    }

    #[test]
    fn null_pointer_refused_even_with_permissions_and_zero_length() {
        for size in [0, 4, u32::MAX] {
            let mut plane = data(std::ptr::null_mut(), DataFlags::READWRITE, size);
            assert!(plane.data_readonly().is_none());
            assert!(plane.data().is_none());
        }
    }

    #[test]
    fn real_readonly_mapping_never_becomes_mutable_reference() {
        struct Mapping(*mut libc::c_void);
        impl Drop for Mapping {
            fn drop(&mut self) {
                // SAFETY: this guard owns the live anonymous mapping below.
                assert_eq!(unsafe { libc::munmap(self.0, 4096) }, 0);
            }
        }
        // SAFETY: anonymous private mapping; no external pointer or FD input.
        let pointer = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(pointer, libc::MAP_FAILED);
        let mapping = Mapping(pointer);
        // SAFETY: mapping is currently writable; initialize before protecting it.
        unsafe { std::ptr::write_bytes(pointer.cast::<u8>(), 37, 4096) };
        // SAFETY: only this test owns the page-aligned mapping.
        assert_eq!(unsafe { libc::mprotect(pointer, 4096, libc::PROT_READ) }, 0);
        let mut plane = data(pointer, DataFlags::READABLE, 4096);
        assert!(plane.data().is_none());
        assert_eq!(plane.data_readonly().unwrap(), &[37; 4096]);
        drop(mapping);
    }

    #[test]
    fn nonnull_zero_length_has_an_empty_readonly_view() {
        let mut byte = 1_u8;
        let mut plane = data((&mut byte as *mut u8).cast(), DataFlags::READABLE, 0);
        assert_eq!(plane.data_readonly(), Some([].as_slice()));
        assert!(plane.data().is_none());
    }
}

impl Data {
    pub fn as_raw(&self) -> &spa_sys::spa_data {
        &self.0
    }

    pub fn type_(&self) -> DataType {
        DataType::from_raw(self.0.type_)
    }

    pub fn flags(&self) -> DataFlags {
        DataFlags::from_bits_retain(self.0.flags)
    }

    pub fn fd(&self) -> RawFd {
        // We don't have a reliable way of checking if the fd is invalid or uninitialized, so we just return it as a RawFd.
        // The client side will need to use unsafe if they want to manipulate the file descriptor.
        self.0.fd as RawFd
    }

    /// Borrows readable mapped bytes without requiring write permission.
    ///
    /// The exclusive Data borrow prevents another safe accessor from creating
    /// a mutable slice until this read-only view has been released. The native
    /// buffer owner must keep the mapping initialized and valid for the borrow,
    /// as required by the existing Data/Buffer ownership boundary.
    pub fn data_readonly(&mut self) -> Option<&[u8]> {
        let len = usize::try_from(self.0.maxsize).ok()?;
        if self.0.data.is_null()
            || !self.flags().contains(DataFlags::READABLE)
            || len > isize::MAX as usize
        {
            return None;
        }
        // SAFETY: Data is borrowed from its live native buffer. A nonnull
        // mapped pointer and maxsize describe the initialized mapping under
        // that boundary; READABLE permits reads, and len is representable.
        // No mutable reference to the possibly read-only memory is created.
        Some(unsafe { std::slice::from_raw_parts(self.0.data.cast::<u8>(), len) })
    }

    pub fn data(&mut self) -> Option<&mut [u8]> {
        if self.0.data.is_null()
            || !self.flags().contains(DataFlags::READWRITE)
            || usize::try_from(self.0.maxsize).ok()? > isize::MAX as usize
        {
            None
        } else {
            unsafe {
                Some(std::slice::from_raw_parts_mut(
                    self.0.data as *mut u8,
                    usize::try_from(self.0.maxsize).unwrap(),
                ))
            }
        }
    }

    pub fn chunk(&self) -> &Chunk {
        assert_ne!(self.0.chunk, std::ptr::null_mut());
        unsafe {
            let chunk: *const spa_sys::spa_chunk = self.0.chunk;
            &*(chunk as *const Chunk)
        }
    }

    pub fn chunk_mut(&mut self) -> &mut Chunk {
        assert_ne!(self.0.chunk, std::ptr::null_mut());
        unsafe {
            let chunk: *mut spa_sys::spa_chunk = self.0.chunk;
            &mut *(chunk as *mut Chunk)
        }
    }
}

impl Debug for Data {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Data")
            .field("type", &self.type_())
            .field("flags", &self.flags())
            .field("fd", &self.fd())
            .field("data", &self.0.data) // Only print the pointer here, as we don't want to print a (potentially very big) slice.
            .field("chunk", &self.chunk())
            .finish()
    }
}

bitflags::bitflags! {
    #[derive(Debug, PartialEq, Eq, Clone, Copy)]
    pub struct ChunkFlags: i32 {
        /// Chunk data is corrupted in some way
        const CORRUPTED = 1<<0;
    }
}

#[repr(transparent)]
pub struct Chunk(spa_sys::spa_chunk);

impl Chunk {
    pub fn as_raw(&self) -> &spa_sys::spa_chunk {
        &self.0
    }

    pub fn size(&self) -> u32 {
        self.0.size
    }

    pub fn size_mut(&mut self) -> &mut u32 {
        &mut self.0.size
    }

    pub fn offset(&self) -> u32 {
        self.0.offset
    }

    pub fn offset_mut(&mut self) -> &mut u32 {
        &mut self.0.offset
    }

    pub fn stride(&self) -> i32 {
        self.0.stride
    }

    pub fn stride_mut(&mut self) -> &mut i32 {
        &mut self.0.stride
    }

    pub fn flags(&self) -> ChunkFlags {
        ChunkFlags::from_bits_retain(self.0.flags)
    }
}

impl Debug for Chunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chunk")
            .field("offset", &self.offset())
            .field("size", &self.size())
            .field("stride", &self.stride())
            .field("flags", &self.flags())
            .finish()
    }
}
