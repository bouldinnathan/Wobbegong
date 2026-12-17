//! Private test-only progress; never success, custody or cleanup authority.
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const NAME: &str = "native-managed-runtime-loss.progress";
const HEADER: &[u8] = b"native-runtime-loss-progress-v1\n";
const MAX_ROWS: u8 = 82;

pub(super) struct Progress<W = File> {
    file: Option<W>,
    rows: u8,
}

impl Progress {
    pub(super) fn start(root: &Path) -> Self {
        // The caller already admitted a fresh private native test root. Existing
        // files/aliases are never overwritten. No fsync/durability claim: losing
        // diagnostics must not replace the original assertion. Regular-file
        // writes are synchronous; arbitrary syscall preemption is not claimed.
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(root.join(NAME))
            .ok()
            .and_then(|mut file| file.write_all(HEADER).ok().map(|()| file));
        Self { file, rows: 0 }
    }
}

fn row(case: u8, phase: u8, bits: u16) -> Option<[u8; 9]> {
    if case > 8 || phase > 9 {
        return None;
    }
    let hex = b"0123456789abcdef";
    Some([
        b'0' + case,
        b':',
        b'0' + phase,
        b':',
        hex[usize::from((bits >> 12) & 15)],
        hex[usize::from((bits >> 8) & 15)],
        hex[usize::from((bits >> 4) & 15)],
        hex[usize::from(bits & 15)],
        b'\n',
    ])
}

impl<W: Write> Progress<W> {
    pub(super) fn record(&mut self, case: u8, phase: u8, bits: u16) {
        let bytes = row(case, phase, bits);
        if self.rows >= MAX_ROWS || bytes.is_none() {
            self.file = None;
            return;
        }
        self.rows += 1;
        if let Some(file) = &mut self.file
            && file.write_all(&bytes.unwrap()).is_err()
        {
            // Stop after any partial write. The bounded reader will reject a
            // torn transcript; no retry can conceal the original write failure.
            self.file = None;
        }
    }
}

#[test]
fn records_are_fixed_width_content_free_and_bounded() {
    assert_eq!(row(0, 0, 0), Some(*b"0:0:0000\n"));
    assert_eq!(row(7, 9, 0xfff9), Some(*b"7:9:fff9\n"));
    assert_eq!(row(8, 1, 3), Some(*b"8:1:0003\n"));
    assert!(row(9, 0, 0).is_none());
    assert!(row(0, 10, 0).is_none());
    let mut progress = Progress {
        file: Some(Vec::new()),
        rows: 0,
    };
    for _ in 0..MAX_ROWS {
        progress.record(0, 0, 0);
    }
    assert_eq!(
        progress.file.as_ref().unwrap().len(),
        9 * usize::from(MAX_ROWS)
    );
    progress.record(0, 0, 0);
    assert!(progress.file.is_none());
    assert_eq!(progress.rows, MAX_ROWS);
}

#[test]
fn write_failure_and_invalid_record_disable_only_diagnostics() {
    struct Fails;
    impl Write for Fails {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut progress = Progress {
        file: Some(Fails),
        rows: 0,
    };
    progress.record(0, 0, 0);
    assert!(progress.file.is_none());
    progress.record(0, 1, 0x01f9);
    assert!(progress.file.is_none());
    let mut progress = Progress {
        file: Some(Vec::new()),
        rows: 0,
    };
    progress.record(9, 0, 0);
    assert!(progress.file.is_none());
}
