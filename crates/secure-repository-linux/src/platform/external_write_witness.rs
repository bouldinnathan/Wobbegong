// Canonical authenticated pending-writer record. Authentication is not quiescence.
// This module grants no rollback authority and performs no process lookup.
use hmac::{Hmac, Mac};
use sha2::Sha256;

const DOMAIN: &[u8] = b"Wobbegong/pending-secret-writer/v1\0";
const MAGIC: &[u8; 8] = b"WBGWIT01";
const MAX_OWNER: usize = 64;
const FIXED: usize = 8 + 16 + 32 * 4 + 16 + 8 + 8 + 4 + 8 + 16 + 1;
const TAG: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::platform) struct Binding {
    pub attempt: [u8; 16],
    pub expected: [u8; 32],
    pub next: [u8; 32],
    pub repository: [u8; 32],
    pub backend: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::platform) struct Writer {
    pub boot: [u8; 16],
    pub namespace_device: u64,
    pub namespace_inode: u64,
    pub pid: u32,
    pub start_ticks: u64,
    pub bus_epoch: [u8; 16],
    pub unique_owner: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::platform) struct Record {
    pub binding: Binding,
    pub writer: Writer,
}

#[derive(Debug, Eq, PartialEq)]
pub(in crate::platform) struct Invalid;

pub(super) fn nonzero(value: &[u8]) -> bool {
    value.iter().any(|&b| b != 0)
}

pub(super) fn owner_valid(s: &str) -> bool {
    if s.len() > MAX_OWNER {
        return false;
    }
    let Some(s) = s.strip_prefix(':') else {
        return false;
    };
    let Some((left, right)) = s.split_once('.') else {
        return false;
    };
    // Admit the observed numeric broker form only, with no alternative encoding.
    [left, right].iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit())
            && (part.len() == 1 || !part.starts_with('0'))
            && part.parse::<u64>().is_ok()
    })
}

impl Record {
    fn validate(&self) -> Result<(), Invalid> {
        let b = &self.binding;
        let w = &self.writer;
        if !nonzero(&b.attempt)
            || !nonzero(&b.expected)
            || !nonzero(&b.next)
            || b.expected == b.next
            || !nonzero(&b.repository)
            || !nonzero(&b.backend)
            || !nonzero(&w.boot)
            || !nonzero(&w.bus_epoch)
            || w.namespace_device == 0
            || w.namespace_inode == 0
            || w.pid == 0
            || w.pid > 0x7fff_ffff_u32
            || w.start_ticks == 0
            || !owner_valid(&w.unique_owner)
        {
            return Err(Invalid);
        }
        Ok(())
    }

    /// The key is supplied by the authenticated repository custody context.
    pub(in crate::platform) fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>, Invalid> {
        self.validate()?;
        if !nonzero(key) {
            return Err(Invalid);
        }
        let b = &self.binding;
        let w = &self.writer;
        let mut out = Vec::with_capacity(FIXED + w.unique_owner.len() + TAG);
        out.extend_from_slice(MAGIC);
        for bytes in [
            &b.attempt[..],
            &b.expected,
            &b.next,
            &b.repository,
            &b.backend,
            &w.boot,
            &w.namespace_device.to_be_bytes(),
            &w.namespace_inode.to_be_bytes(),
            &w.pid.to_be_bytes(),
            &w.start_ticks.to_be_bytes(),
            &w.bus_epoch,
        ] {
            out.extend_from_slice(bytes);
        }
        out.push(u8::try_from(w.unique_owner.len()).map_err(|_| Invalid)?);
        out.extend_from_slice(w.unique_owner.as_bytes());
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Invalid)?;
        mac.update(DOMAIN);
        mac.update(&out);
        out.extend_from_slice(&mac.finalize().into_bytes());
        Ok(out)
    }

    /// Verifies authentication and exact expected binding before exposing a writer.
    /// Callers must still prove whole-writer termination/no replay independently.
    pub(in crate::platform) fn open(
        bytes: &[u8],
        key: &[u8; 32],
        binding: &Binding,
    ) -> Result<Self, Invalid> {
        if bytes.len() < FIXED + TAG || bytes.len() > FIXED + MAX_OWNER + TAG || !nonzero(key) {
            return Err(Invalid);
        }
        let (body, tag) = bytes.split_at(bytes.len() - TAG);
        let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Invalid)?;
        mac.update(DOMAIN);
        mac.update(body);
        mac.verify_slice(tag).map_err(|_| Invalid)?;
        let mut reader = Reader(body);
        if &reader.take::<8>()? != MAGIC {
            return Err(Invalid);
        }
        let actual = Binding {
            attempt: reader.take()?,
            expected: reader.take()?,
            next: reader.take()?,
            repository: reader.take()?,
            backend: reader.take()?,
        };
        if &actual != binding {
            return Err(Invalid);
        }
        let mut writer = Writer {
            boot: reader.take()?,
            namespace_device: u64::from_be_bytes(reader.take()?),
            namespace_inode: u64::from_be_bytes(reader.take()?),
            pid: u32::from_be_bytes(reader.take()?),
            start_ticks: u64::from_be_bytes(reader.take()?),
            bus_epoch: reader.take()?,
            unique_owner: String::new(),
        };
        let size = usize::from(reader.take::<1>()?[0]);
        if size > MAX_OWNER || reader.0.len() != size {
            return Err(Invalid);
        }
        std::str::from_utf8(reader.0)
            .map_err(|_| Invalid)?
            .clone_into(&mut writer.unique_owner);
        let result = Self {
            binding: actual,
            writer,
        };
        result.validate()?;
        Ok(result)
    }
}

struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Invalid> {
        let bytes = self
            .0
            .get(..N)
            .ok_or(Invalid)?
            .try_into()
            .map_err(|_| Invalid)?;
        self.0 = &self.0[N..];
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record() -> Record {
        Record {
            binding: Binding {
                attempt: [1; 16],
                expected: [2; 32],
                next: [3; 32],
                repository: [4; 32],
                backend: [5; 32],
            },
            writer: Writer {
                boot: [6; 16],
                namespace_device: 7,
                namespace_inode: 8,
                pid: 9,
                start_ticks: 10,
                bus_epoch: [11; 16],
                unique_owner: ":1.12".to_owned(),
            },
        }
    }
    const KEY: [u8; 32] = [42; 32];
    #[test]
    fn independent_python_wire_vector() {
        let r = record();
        assert_eq!(
            r.seal(&KEY).unwrap().as_slice(),
            include_bytes!("external_write_witness_vector.bin")
        );
        assert_eq!(
            Record::open(
                include_bytes!("external_write_witness_vector.bin"),
                &KEY,
                &r.binding
            )
            .unwrap(),
            r
        );
    }
    #[test]
    fn roundtrip_and_exact_encoding() {
        let r = record();
        let bytes = r.seal(&KEY).unwrap();
        assert_eq!(bytes.len(), FIXED + 5 + TAG);
        assert_eq!(Record::open(&bytes, &KEY, &r.binding).unwrap(), r);
        assert_eq!(r.seal(&KEY).unwrap(), bytes);
    }
    #[test]
    fn every_single_byte_corruption_refused() {
        let r = record();
        let bytes = r.seal(&KEY).unwrap();
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 1;
            assert!(Record::open(&b, &KEY, &r.binding).is_err(), "offset {i}");
        }
    }
    #[test]
    fn truncation_extension_wrong_key_refused() {
        let r = record();
        let bytes = r.seal(&KEY).unwrap();
        for end in 0..bytes.len() {
            assert!(Record::open(&bytes[..end], &KEY, &r.binding).is_err());
        }
        let mut b = bytes.clone();
        b.push(0);
        assert!(Record::open(&b, &KEY, &r.binding).is_err());
        assert!(Record::open(&bytes, &[43; 32], &r.binding).is_err());
        assert!(Record::open(&bytes, &[0; 32], &r.binding).is_err());
        assert!(r.seal(&[0; 32]).is_err());
    }
    #[test]
    fn cross_attempt_root_repository_backend_refused() {
        let r = record();
        let bytes = r.seal(&KEY).unwrap();
        for i in 0..5 {
            let mut b = r.binding.clone();
            match i {
                0 => b.attempt[0] ^= 1,
                1 => b.expected[0] ^= 1,
                2 => b.next[0] ^= 1,
                3 => b.repository[0] ^= 1,
                _ => b.backend[0] ^= 1,
            }
            assert!(Record::open(&bytes, &KEY, &b).is_err());
        }
    }
    #[test]
    fn malformed_owner_and_identity_refused() {
        for s in [
            "",
            "org.freedesktop.secrets",
            ":1",
            ":1.2.3",
            ":01.2",
            ":1.02",
            ":1.-2",
            ":1.é",
            ":18446744073709551616.1",
        ] {
            let mut r = record();
            r.writer.unique_owner = s.to_owned();
            assert!(r.seal(&KEY).is_err(), "{s}");
        }
        for i in 0..12 {
            let mut r = record();
            match i {
                0 => r.binding.attempt = [0; 16],
                1 => r.binding.expected = [0; 32],
                2 => r.binding.next = r.binding.expected,
                3 => r.binding.repository = [0; 32],
                4 => r.binding.backend = [0; 32],
                5 => r.writer.boot = [0; 16],
                6 => r.writer.namespace_device = 0,
                7 => r.writer.namespace_inode = 0,
                8 => r.writer.pid = 0,
                9 => r.writer.pid = u32::MAX,
                10 => r.writer.start_ticks = 0,
                _ => r.writer.bus_epoch = [0; 16],
            }
            assert!(r.seal(&KEY).is_err());
        }
    }
    #[test]
    fn authenticated_malformed_payload_refused() {
        let r = record();
        let bytes = r.seal(&KEY).unwrap();
        for offset in [0, FIXED - 1, FIXED] {
            let mut body = bytes[..bytes.len() - TAG].to_vec();
            body[offset] = 255;
            let mut mac = Hmac::<Sha256>::new_from_slice(&KEY).unwrap();
            mac.update(DOMAIN);
            mac.update(&body);
            body.extend_from_slice(&mac.finalize().into_bytes());
            assert!(Record::open(&body, &KEY, &r.binding).is_err());
        }
    }
}

#[path = "writer_process.rs"]
pub(in crate::platform) mod process;
