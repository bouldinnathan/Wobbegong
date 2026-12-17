//! Read bounded ZIP metadata and selected entries without extracting files.

use std::cell::Cell;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use rc_zip_sync::rc_zip::parse::{EntryKind, Method};
use rc_zip_sync::{ArchiveHandle, EntryHandle, HasCursor, ReadZipWithSize};
use zeroize::Zeroizing;

const MAX_ZIP_ENTRIES: usize = 20_000;
const MAX_CATALOG_READ_BYTES: usize = 8 * 1024 * 1024;
const MAX_ENTRY_PATH_BYTES: usize = 512;

pub(super) type Directory<'a> = ArchiveHandle<'a, Input>;
pub(super) type ZipEntry<'a> = EntryHandle<'a, Input>;

pub(super) fn selection(files: &[String]) -> Result<Option<&Path>, String> {
    let is_zip = |name: &str| {
        Path::new(name)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("zip"))
    };
    if let [file] = files
        && is_zip(file)
    {
        return Ok(Some(Path::new(file)));
    }
    if files.iter().any(|file| is_zip(file)) {
        return Err("choose one Discord ZIP or select extracted JSON files".into());
    }
    Ok(None)
}

pub(super) fn is_relative_path(path: &str) -> bool {
    path.len() <= MAX_ENTRY_PATH_BYTES
        && !path.contains(['\\', '\0'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && !matches!(part, "." | ".."))
}

pub(super) fn json_stem(path: &str) -> Option<&str> {
    let (stem, extension) = path.rsplit_once('.')?;
    (is_relative_path(path) && extension.eq_ignore_ascii_case("json")).then_some(stem)
}

// Bound I/O during the library's directory scan, before it builds an index.
pub(super) struct Input {
    file: File,
    size: u64,
    catalog_bytes_left: Cell<Option<usize>>,
}

impl HasCursor for Input {
    type Cursor<'a> = PackageZipReader<'a>;

    fn cursor_at(&self, offset: u64) -> Self::Cursor<'_> {
        PackageZipReader {
            reader: self.file.cursor_at(offset),
            catalog_bytes_left: &self.catalog_bytes_left,
        }
    }
}

pub(super) struct PackageZipReader<'a> {
    reader: <File as HasCursor>::Cursor<'a>,
    catalog_bytes_left: &'a Cell<Option<usize>>,
}

impl Read for PackageZipReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let Some(remaining) = self.catalog_bytes_left.get() else {
            return self.reader.read(bytes);
        };
        if remaining == 0 {
            return Err(io::Error::other("Discord ZIP catalog exceeds 8 MiB"));
        }
        let limit = remaining.min(bytes.len());
        let read = self.reader.read(&mut bytes[..limit])?;
        self.catalog_bytes_left.set(Some(remaining - read));
        Ok(read)
    }
}

impl Input {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        let file = open_archive_file(path).map_err(|_| "could not open the Discord ZIP")?;
        let metadata = file
            .metadata()
            .map_err(|_| "could not check the Discord ZIP")?;
        if !metadata.is_file() {
            return Err("choose a regular Discord ZIP file".into());
        }
        Ok(Self {
            file,
            size: metadata.len(),
            catalog_bytes_left: Cell::new(None),
        })
    }

    pub(super) fn directory(&self) -> Result<Directory<'_>, String> {
        self.catalog_bytes_left.set(Some(MAX_CATALOG_READ_BYTES));
        let zip = self.read_zip_with_size(self.size);
        let budget = self.catalog_bytes_left.replace(None);
        let zip = zip.map_err(|_| {
            if budget == Some(0) {
                "the Discord ZIP catalog exceeds 8 MiB"
            } else {
                "choose a valid single-file Discord ZIP"
            }
        })?;
        if zip.entries().nth(MAX_ZIP_ENTRIES).is_some() {
            return Err("the Discord ZIP exceeds 20,000 entries".into());
        }
        Ok(zip)
    }

    pub(super) fn read_text(
        &self,
        entry: &ZipEntry<'_>,
        limit: usize,
    ) -> Result<Zeroizing<String>, String> {
        if entry.flags & !0x080e != 0
            || entry.kind() != EntryKind::File
            || !matches!(entry.method, Method::Store | Method::Deflate)
        {
            return Err(
                "choose an unencrypted Discord ZIP with regular stored or deflated entries".into(),
            );
        }
        let size = entry.uncompressed_size;
        if size > limit as u64 || entry.compressed_size > limit as u64 + 65_536 {
            return Err("a selected Discord ZIP entry exceeds its import size limit".into());
        }
        validate_entry_header(entry, &self.file)?;
        let mut raw = Zeroizing::new(String::new());
        entry
            .reader()
            .take(size + 1)
            .read_to_string(&mut raw)
            .map_err(|_| "could not read or verify UTF-8 JSON from the Discord ZIP")?;
        if raw.len() as u64 != size {
            return Err("the Discord ZIP entry has an inconsistent size".into());
        }
        Ok(raw)
    }
}

fn validate_entry_header(entry: &ZipEntry<'_>, file: &File) -> Result<(), String> {
    let invalid = "the Discord ZIP entry does not match its directory";
    let mut reader = file.cursor_at(entry.header_offset);
    let mut header = [0u8; 30];
    reader.read_exact(&mut header).map_err(|_| invalid)?;
    let name_length = usize::from(u16::from_le_bytes([header[26], header[27]]));
    if header[..4] != *b"PK\x03\x04"
        || u16::from_le_bytes([header[6], header[7]]) != entry.flags
        || u16::from_le_bytes([header[8], header[9]]) != u16::from(entry.method)
        || name_length != entry.name.len()
        || name_length > MAX_ENTRY_PATH_BYTES
    {
        return Err(invalid.into());
    }
    let mut name = [0; MAX_ENTRY_PATH_BYTES];
    let actual = &mut name[..name_length];
    reader.read_exact(actual).map_err(|_| invalid)?;
    if actual != entry.name.as_bytes() {
        return Err(invalid.into());
    }
    Ok(())
}

pub(super) fn open_archive_file(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, open};
        open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map(fs::File::from)
        .map_err(std::io::Error::from)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::other("choose a regular package file"));
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    fs::File::open(path)
}
