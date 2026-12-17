//! Untrusted user-selected files, pinned once and streamed under the GUI charge.
use contract::command::{
    MAX_HISTORY_CHUNK_BYTES_V1, MAX_HISTORY_IMPORT_BYTES_V1, MAX_INVITE_BYTES_V1,
};
use rustix::fs::{FileType, Mode, OFlags, fstat, open};
use std::{fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

const INVITATION_MAGIC: &[u8; 12] = b"WBG-INVITE\0\x01";
const INVITATION_HEADER: usize = 20;
const INVITATION_MAX: usize = INVITATION_HEADER + MAX_INVITE_BYTES_V1 + MAX_HISTORY_IMPORT_BYTES_V1;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pick {
    Invite,
    History,
}

pub(super) struct Input {
    invite: Option<Zeroizing<Vec<u8>>>,
    history: Option<History>,
}
struct History {
    file: File,
    total: usize,
    offset: usize,
    chunk: Option<Zeroizing<Vec<u8>>>,
}
impl Input {
    pub(super) const MAX_BYTES: usize = MAX_HISTORY_CHUNK_BYTES_V1 + MAX_INVITE_BYTES_V1;
    pub(super) fn new() -> Self {
        Self {
            invite: None,
            history: None,
        }
    }
    pub(super) fn missing(&self, pick: Pick) -> bool {
        match pick {
            Pick::Invite => self.invite.is_none(),
            Pick::History => self.history.is_none(),
        }
    }
    pub(super) fn ready(&self) -> bool {
        self.invite.is_some() && self.history.is_some()
    }
    pub(super) fn select(&mut self, pick: Pick, path: &Path) -> Result<(), ()> {
        if !self.missing(pick) {
            return Err(());
        }
        let limit = match pick {
            Pick::Invite => INVITATION_MAX,
            Pick::History => MAX_HISTORY_IMPORT_BYTES_V1,
        };
        let (file, total) = regular(path, limit)?;
        match pick {
            Pick::Invite => {
                self.read_invitation(file, total)?;
            }
            Pick::History => {
                self.history = Some(History {
                    file,
                    total,
                    offset: 0,
                    chunk: None,
                });
            }
        }
        Ok(())
    }
    fn read_invitation(&mut self, mut file: File, total: usize) -> Result<(), ()> {
        let mut header = Zeroizing::new([0; INVITATION_HEADER]);
        let read = total.min(INVITATION_HEADER);
        file.read_exact(&mut header[..read]).map_err(|_| ())?;
        if header[..read].starts_with(b"WBG-INVITE") {
            if read != INVITATION_HEADER
                || &header[..12] != INVITATION_MAGIC
                || self.history.is_some()
            {
                return Err(());
            }
            let invite = usize::try_from(u32::from_be_bytes(
                header[12..16].try_into().map_err(|_| ())?,
            ))
            .map_err(|_| ())?;
            let history = usize::try_from(u32::from_be_bytes(
                header[16..20].try_into().map_err(|_| ())?,
            ))
            .map_err(|_| ())?;
            if invite == 0
                || invite > MAX_INVITE_BYTES_V1
                || history == 0
                || history > MAX_HISTORY_IMPORT_BYTES_V1
                || INVITATION_HEADER
                    .checked_add(invite)
                    .and_then(|n| n.checked_add(history))
                    != Some(total)
            {
                return Err(());
            }
            let mut bytes = buffer(invite)?;
            file.read_exact(&mut bytes).map_err(|_| ())?;
            self.invite = Some(bytes);
            self.history = Some(History {
                file,
                total: history,
                offset: 0,
                chunk: None,
            });
        } else {
            if total > MAX_INVITE_BYTES_V1 {
                return Err(());
            }
            let mut bytes = buffer(total)?;
            bytes[..read].copy_from_slice(&header[..read]);
            file.read_exact(&mut bytes[read..]).map_err(|_| ())?;
            eof(&mut file)?;
            self.invite = Some(bytes);
        }
        Ok(())
    }
    pub(super) fn total(&self) -> Result<usize, ()> {
        Ok(self.history.as_ref().ok_or(())?.total)
    }
    pub(super) fn offset(&self) -> Result<usize, ()> {
        Ok(self.history.as_ref().ok_or(())?.offset)
    }
    pub(super) fn invite(&self) -> Result<&[u8], ()> {
        self.invite.as_deref().map(Vec::as_slice).ok_or(())
    }
    pub(super) fn prepare_chunk(&mut self) -> Result<(), ()> {
        let history = self.history.as_mut().ok_or(())?;
        if history.chunk.is_none() {
            let remaining = history.total.checked_sub(history.offset).ok_or(())?;
            if remaining == 0 {
                return Err(());
            }
            let mut bytes = buffer(remaining.min(MAX_HISTORY_CHUNK_BYTES_V1))?;
            history.file.read_exact(&mut bytes).map_err(|_| ())?;
            if bytes.len() == remaining {
                eof(&mut history.file)?;
            }
            history.chunk = Some(bytes);
        }
        Ok(())
    }
    pub(super) fn chunk(&self) -> Result<&[u8], ()> {
        self.history
            .as_ref()
            .ok_or(())?
            .chunk
            .as_deref()
            .map(Vec::as_slice)
            .ok_or(())
    }
    pub(super) fn advance(&mut self) -> Result<(), ()> {
        let history = self.history.as_mut().ok_or(())?;
        let chunk = history.chunk.take().ok_or(())?;
        history.offset = history
            .offset
            .checked_add(chunk.len())
            .filter(|n| *n <= history.total)
            .ok_or(())?;
        Ok(())
    }
}
fn regular(path: &Path, limit: usize) -> Result<(File, usize), ()> {
    // Nonblocking open refuses special files before reading. The selected path
    // grants no identity trust; subsequent operations never reopen it. Parent
    // symlinks and in-place edits do not authorize the resulting bytes.
    if !path.is_absolute() || path.as_os_str().len() > 4096 {
        return Err(());
    }
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|_| ())?;
    let stat = fstat(&fd).map_err(|_| ())?;
    let length = usize::try_from(stat.st_size).map_err(|_| ())?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || length == 0
        || length > limit
    {
        return Err(());
    }
    Ok((File::from(fd), length))
}
fn buffer(length: usize) -> Result<Zeroizing<Vec<u8>>, ()> {
    let mut value = Zeroizing::new(Vec::new());
    value.try_reserve_exact(length).map_err(|_| ())?;
    if value.capacity() != length {
        return Err(());
    }
    value.resize(length, 0);
    Ok(value)
}
fn eof(file: &mut File) -> Result<(), ()> {
    let mut byte = Zeroizing::new([0]);
    if file.read(&mut *byte).map_err(|_| ())? != 0 {
        return Err(());
    }
    Ok(())
}

#[cfg(test)]
#[path = "profile_import_tests.rs"]
mod tests;
