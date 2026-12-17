//! Outer test-owned synthetic file; helper SIGKILL does not lose its cleanup owner.
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(super) const CONTENT: &[u8] = b"public synthetic fixture canary v1\n";

pub(super) struct PrivateCanary(Option<PathBuf>);
impl PrivateCanary {
    pub(super) fn create() -> Result<Self, ()> {
        let mut random = [0; 16];
        getrandom::fill(&mut random).map_err(|_| ())?;
        let mut suffix = String::with_capacity(32);
        for byte in random {
            write!(&mut suffix, "{byte:02x}").map_err(|_| ())?;
        }
        let path = PathBuf::from(format!("/tmp/wbg-carrier-canary-{suffix}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| ())?;
        let owned = Self(Some(path));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(owned.path()?.join("canary.v1"))
            .map_err(|_| ())?;
        file.write_all(CONTENT).map_err(|_| ())?;
        Ok(owned)
    }
    pub(super) fn path(&self) -> Result<&Path, ()> {
        self.0.as_deref().ok_or(())
    }
    pub(super) fn remove(&mut self) -> Result<(), ()> {
        let Some(path) = self.0.take() else {
            return Ok(());
        };
        let file = fs::remove_file(path.join("canary.v1"));
        let directory = fs::remove_dir(path);
        file.map_err(|_| ())?;
        directory.map_err(|_| ())
    }
}
impl Drop for PrivateCanary {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

pub(super) fn verify(path: &Path) -> Result<(), ()> {
    let mut bytes = Vec::new();
    File::open(path.join("canary.v1"))
        .map_err(|_| ())?
        .take(64)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes != CONTENT {
        return Err(());
    }
    Ok(())
}
