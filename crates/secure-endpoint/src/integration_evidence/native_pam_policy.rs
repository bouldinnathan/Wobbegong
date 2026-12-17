//! Fixed PAM-policy file evidence, never an authentication result or permit.

use sha2::{Digest, Sha256};
use std::{fmt, fs::File, io, os::unix::fs::FileExt};

mod files;

const POLICY: &[u8] = b"auth required /usr/lib/security/pam_unix.so\naccount required /usr/lib/security/pam_unix.so\n";
pub(super) const POLICY_NAME: &str = "wobbegong-local-auth-v1";
const MODULE_NAME: &str = "pam_unix.so";
const HELPER_NAME: &str = "unix_chkpwd";
const MODULE_LIMIT: u64 = 16 * 1024 * 1024;
const HELPER_LIMIT: u64 = 4 * 1024 * 1024;

/// Content-free refusal of policy-file evidence, not a PAM result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativePamPolicyErrorV1;

impl fmt::Display for NativePamPolicyErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("native authentication policy unavailable")
    }
}
impl std::error::Error for NativePamPolicyErrorV1 {}

type Result<T> = std::result::Result<T, NativePamPolicyErrorV1>;
const REFUSED: NativePamPolicyErrorV1 = NativePamPolicyErrorV1;

fn unavailable<T>(_: T) -> NativePamPolicyErrorV1 {
    REFUSED
}

#[derive(Clone, Copy)]
enum Kind {
    Policy,
    DebianPolicy,
    Module,
    Helper,
    DebianHelper,
}

#[path = "native_pam_policy/layout.rs"]
mod layout;

impl Kind {
    fn mode(self, mode: u32) -> bool {
        match self {
            Self::Policy | Self::DebianPolicy => mode == 0o644,
            Self::Module => matches!(mode, 0o644 | 0o755),
            Self::Helper => matches!(mode, 0o4755 | 0o6755),
            Self::DebianHelper => mode == 0o2755,
        }
    }

    fn length(self, length: u64) -> bool {
        match self {
            Self::Policy => length == POLICY.len() as u64,
            Self::DebianPolicy => length == layout::DEBIAN_POLICY.len() as u64,
            Self::Module => (64..=MODULE_LIMIT).contains(&length),
            Self::Helper | Self::DebianHelper => (64..=HELPER_LIMIT).contains(&length),
        }
    }

    fn policy(self) -> Option<&'static [u8]> {
        match self {
            Self::Policy => Some(POLICY),
            Self::DebianPolicy => Some(layout::DEBIAN_POLICY),
            Self::Module | Self::Helper | Self::DebianHelper => None,
        }
    }

    fn group(self) -> u32 {
        match self {
            Self::DebianHelper => 42,
            _ => 0,
        }
    }
}

// One bounded positioned read sequence; no shared offset or unbounded read_to_end.
// This also gives pure tests short-read, EOF, growth and I/O-failure coverage.
fn digest(
    kind: Kind,
    length: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<usize>,
) -> Result<[u8; 32]> {
    if !kind.length(length) {
        return Err(REFUSED);
    }
    let mut buffer = [0_u8; 16 * 1024];
    let mut magic = [0_u8; 4];
    let mut offset = 0_u64;
    let mut hash = Sha256::new();
    while offset < length {
        let requested =
            usize::try_from((length - offset).min(buffer.len() as u64)).map_err(unavailable)?;
        let count = read(offset, &mut buffer[..requested]).map_err(unavailable)?;
        if count == 0 || count > requested {
            return Err(REFUSED);
        }
        if let Some(policy) = kind.policy() {
            let start = usize::try_from(offset).map_err(unavailable)?;
            if buffer[..count] != policy[start..start + count] {
                return Err(REFUSED);
            }
        } else if offset < 4 {
            let start = usize::try_from(offset).map_err(unavailable)?;
            let take = count.min(4 - start);
            magic[start..start + take].copy_from_slice(&buffer[..take]);
        }
        hash.update(&buffer[..count]);
        offset += u64::try_from(count).map_err(unavailable)?;
    }
    if read(length, &mut buffer[..1]).map_err(unavailable)? != 0
        || (kind.policy().is_none() && magic != *b"\x7fELF")
    {
        return Err(REFUSED);
    }
    Ok(hash.finalize().into())
}

struct Artifact {
    file: File,
    stamp: files::Stamp,
    digest: [u8; 32],
    kind: Kind,
}

impl Artifact {
    fn open(directory: &File, name: &str, kind: Kind, expected: [u8; 32]) -> Result<Self> {
        let file = files::open_file(directory, name)?;
        let stamp = files::Stamp::of(&file)?;
        if !stamp.artifact(kind) {
            return Err(REFUSED);
        }
        let actual = digest(kind, stamp.length, |offset, buffer| {
            file.read_at(buffer, offset)
        })?;
        if actual != expected || files::Stamp::of(&file)? != stamp {
            return Err(REFUSED);
        }
        let artifact = Self {
            file,
            stamp,
            digest: actual,
            kind,
        };
        artifact.named(directory, name)?;
        Ok(artifact)
    }

    fn named(&self, directory: &File, name: &str) -> Result<()> {
        if files::Stamp::of(&self.file)? != self.stamp
            || files::Stamp::of(&files::open_file(directory, name)?)? != self.stamp
        {
            return Err(REFUSED);
        }
        Ok(())
    }

    fn check(&self, directory: &File, name: &str) -> Result<()> {
        self.named(directory, name)?;
        let actual = digest(self.kind, self.stamp.length, |offset, buffer| {
            self.file.read_at(buffer, offset)
        })?;
        if actual != self.digest {
            return Err(REFUSED);
        }
        self.named(directory, name)
    }
}

struct Snapshot {
    directories: files::Directories,
    policy: Artifact,
    module: Artifact,
    helper: Artifact,
}

impl Snapshot {
    fn capture(root: File, module: [u8; 32], helper: [u8; 32]) -> Result<Self> {
        let directories = files::Directories::open(root)?;
        let policy_kind = directories.layout().policy_kind();
        // Missing dedicated service refuses before either executable is inspected.
        // There is no "other", vendor-directory or /etc/pam.conf fallback.
        let policy = Artifact::open(
            directories.policy(),
            POLICY_NAME,
            policy_kind,
            Sha256::digest(policy_kind.policy().ok_or(REFUSED)?).into(),
        )?;
        let module = Artifact::open(directories.module(), MODULE_NAME, Kind::Module, module)?;
        let helper = Artifact::open(
            directories.helper(),
            HELPER_NAME,
            directories.layout().helper_kind(),
            helper,
        )?;
        Ok(Self {
            directories,
            policy,
            module,
            helper,
        })
    }

    fn check(&self, root: &File) -> Result<()> {
        self.directories.check(root)?;
        self.policy.check(self.directories.policy(), POLICY_NAME)?;
        self.module.check(self.directories.module(), MODULE_NAME)?;
        self.helper.check(self.directories.helper(), HELPER_NAME)?;
        // Fence mutations observed while another file was being checked.
        self.policy.named(self.directories.policy(), POLICY_NAME)?;
        self.module.named(self.directories.module(), MODULE_NAME)?;
        self.helper.named(self.directories.helper(), HELPER_NAME)?;
        self.directories.check(root)
    }
}

/// Retained, read-only evidence for two exact Linux-PAM deployment layouts.
///
/// This is not an authentication provider, receipt or executable authorization.
/// It cannot invoke PAM, install policy, return a file descriptor, or unlock a
/// profile. The default build and normal launcher do not include this API.
///
/// The dedicated `/etc/pam.d/wobbegong-local-auth-v1` file must be exactly:
/// ```text
/// auth required /usr/lib/security/pam_unix.so
/// account required /usr/lib/security/pam_unix.so
/// ```
/// Alternatively, the exact Debian/Ubuntu `x86_64` policy uses
/// `/usr/lib/x86_64-linux-gnu/security/pam_unix.so` on both lines and pairs it
/// only with `/usr/sbin/unix_chkpwd`, root-owned, group 42 (the deployment's
/// shadow group), mode 02755. This support assumes the independently reviewed
/// module uses that exact helper and the deployment assigns shadow to group 42.
/// No other architecture, group mapping, mixed layout or helper mode is admitted.
/// Both lines require a final LF. No includes, comments, options, alternate
/// service or fallback are accepted. Each layout's fixed module and helper
/// must match **independently reviewed** digests, not hashes freshly derived
/// from untrusted installed/downloaded bytes. Their contents are not executed.
/// All fixed path components except the specified Debian helper group must be root-owned, root-group, non-symlink and
/// not group/other writable. Files must be singly linked. Policy mode is 0644;
/// module mode 0644 or 0755; Arch helper mode 04755 or 06755. Other layouts refuse.
///
/// Root ownership is relative to the current user/mount namespace. It does not
/// establish host authority or the worker's namespace, process, display or
/// account admission. The OS, PAM implementation, loader and transitive libraries
/// still need separate review. ELF magic is only a shape check. A matching digest
/// does not establish the module's compiled helper path or safe behavior.
///
/// Changes observed at revalidation permanently retire this owner. These checks
/// are not atomic with a future PAM load and do not freeze installed paths or
/// defend against hostile root, namespace management or a compromised caller.
/// Reads are byte-bounded, not latency-bounded; run before active custody or in
/// an independently supervised, cancellable worker. No credentials enter this API.
///
/// A caller cannot manufacture this owner from a success flag or fixture record:
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePamPolicySnapshotV1;
/// let forged = NativePamPolicySnapshotV1 { snapshot: None };
/// ```
pub struct NativePamPolicySnapshotV1 {
    snapshot: Option<Snapshot>,
}

impl NativePamPolicySnapshotV1 {
    /// Opens the fixed policy, module and helper with read-only CLOEXEC handles.
    ///
    /// No ambient account record, credential, fallback service or environment
    /// override is read. Only an independently admitted worker may later use
    /// this file evidence, after its own provenance and authentication checks.
    ///
    /// # Errors
    /// Refuses absent or changed paths, unsafe ownership/mode/type/link count,
    /// non-exact policy, invalid size/magic/digest or any filesystem error.
    pub fn open(
        independently_reviewed_module_sha256: [u8; 32],
        independently_reviewed_helper_sha256: [u8; 32],
    ) -> Result<Self> {
        let snapshot = Snapshot::capture(
            files::root()?,
            independently_reviewed_module_sha256,
            independently_reviewed_helper_sha256,
        )?;
        let mut owner = Self {
            snapshot: Some(snapshot),
        };
        owner.check_current()?;
        Ok(owner)
    }

    /// Rechecks original file identities, metadata, names and bounded contents.
    ///
    /// Requires mutable ownership; no clone, serialized receipt or descriptor
    /// escape exists. Failure retires all retained descriptors and is sticky.
    /// A successful check is a file observation only, never user authentication.
    ///
    /// # Errors
    /// Refuses previously retired evidence, any observed change or I/O error.
    pub fn check_current(&mut self) -> Result<()> {
        if self.snapshot.is_none() {
            return Err(REFUSED);
        }
        self.check_root(files::root())
    }

    fn check_root(&mut self, root: Result<File>) -> Result<()> {
        let result = root.and_then(|root| self.snapshot.as_ref().ok_or(REFUSED)?.check(&root));
        if result.is_err() {
            self.snapshot = None;
        }
        result
    }
}

impl fmt::Debug for NativePamPolicySnapshotV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativePamPolicySnapshotV1([REDACTED])")
    }
}

#[cfg(test)]
#[path = "native_pam_policy/tests.rs"]
mod tests;
