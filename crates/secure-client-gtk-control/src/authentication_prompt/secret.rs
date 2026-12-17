//! Fixed-capacity edit mirror; never materialize a GTK-owned plaintext getter copy.
use zeroize::{Zeroize, Zeroizing};

const LIMIT: usize = 511;
pub(super) struct Secret {
    bytes: Box<Zeroizing<[u8; LIMIT]>>,
    len: usize,
}
impl Secret {
    pub(super) fn new() -> Self {
        Self {
            bytes: Box::new(Zeroizing::new([0; LIMIT])),
            len: 0,
        }
    }
    fn text(&self) -> Result<&str, ()> {
        std::str::from_utf8(&self.bytes[..self.len]).map_err(|_| ())
    }
    fn offset(&self, position: i32) -> Result<usize, ()> {
        let position = usize::try_from(position).map_err(|_| ())?;
        let text = self.text()?;
        if position == text.chars().count() {
            return Ok(self.len);
        }
        text.char_indices()
            .nth(position)
            .map(|(offset, _)| offset)
            .ok_or(())
    }
    pub(super) fn insert(&mut self, position: i32, text: &str) -> Result<(), ()> {
        let len = self
            .len
            .checked_add(text.len())
            .filter(|&len| len <= LIMIT)
            .ok_or(())?;
        if text.as_bytes().contains(&0) {
            return Err(());
        }
        let at = self.offset(position)?;
        self.bytes.copy_within(at..self.len, at + text.len());
        self.bytes[at..at + text.len()].copy_from_slice(text.as_bytes());
        self.len = len;
        Ok(())
    }
    pub(super) fn delete(&mut self, start: i32, end: i32) -> Result<(), ()> {
        let start = self.offset(start)?;
        let end = if end == -1 {
            self.len
        } else {
            self.offset(end)?
        };
        if end < start {
            return Err(());
        }
        self.bytes.copy_within(end..self.len, start);
        let remaining = self.len - (end - start);
        self.bytes[remaining..self.len].zeroize();
        self.len = remaining;
        Ok(())
    }
    pub(super) fn matches(&self, bytes: usize, chars: usize) -> bool {
        self.len == bytes && self.text().is_ok_and(|text| text.chars().count() == chars)
    }
    pub(super) fn take(&mut self) -> Result<Zeroizing<Vec<u8>>, ()> {
        if self.len == 0 {
            return Err(());
        }
        let bytes = Zeroizing::new(self.bytes[..self.len].to_vec());
        self.clear();
        Ok(bytes)
    }
    pub(super) fn clear(&mut self) {
        self.bytes.zeroize();
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_positions_and_middle_edits_preserve_exact_bytes() {
        let mut secret = Secret::new();
        secret.insert(0, "a🦈éz").unwrap();
        secret.insert(2, "中").unwrap();
        assert!(secret.matches(11, 5));
        secret.delete(1, 3).unwrap();
        assert_eq!(&*secret.take().unwrap(), "aéz".as_bytes());
        assert!(secret.bytes.iter().all(|&byte| byte == 0));
        assert!(secret.take().is_err());
    }
    #[test]
    fn invalid_edits_do_not_change_the_secret() {
        let mut secret = Secret::new();
        secret.insert(0, "abc").unwrap();
        for (position, value) in [(-1, "x"), (4, "x"), (1, "\0"), (1, "x\0y")] {
            assert!(secret.insert(position, value).is_err());
        }
        for (start, end) in [(-1, 2), (2, 1), (0, -2), (0, 4), (4, -1)] {
            assert!(secret.delete(start, end).is_err());
        }
        assert_eq!(&*secret.take().unwrap(), b"abc");
    }
    #[test]
    fn byte_limit_is_exact_and_overflow_never_truncates() {
        let mut secret = Secret::new();
        secret.insert(0, &"a".repeat(510)).unwrap();
        assert!(secret.insert(510, "é").is_err());
        assert!(secret.matches(510, 510));
        secret.insert(0, "b").unwrap();
        assert!(secret.insert(0, "x").is_err());
        assert_eq!(secret.take().unwrap().len(), LIMIT);
        assert!(secret.bytes.iter().all(|&byte| byte == 0));
    }
    #[test]
    fn deletion_and_clear_zeroize_unused_storage() {
        let mut secret = Secret::new();
        secret.insert(0, "public synthetic password").unwrap();
        secret.delete(6, -1).unwrap();
        assert!(secret.bytes[6..].iter().all(|&byte| byte == 0));
        secret.clear();
        assert!(secret.matches(0, 0));
        assert!(secret.bytes.iter().all(|&byte| byte == 0));
        secret.delete(0, -1).unwrap();
    }
}
