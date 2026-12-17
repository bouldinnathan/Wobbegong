//! Two exact deployment layouts; policy text selects, never a caller path.
use super::{Kind, POLICY, REFUSED, Result};

pub(super) const DEBIAN_POLICY: &[u8] = b"auth required /usr/lib/x86_64-linux-gnu/security/pam_unix.so\naccount required /usr/lib/x86_64-linux-gnu/security/pam_unix.so\n";

#[derive(Clone, Copy)]
pub(super) enum Layout {
    Arch,
    DebianX86_64,
}

impl Layout {
    pub(super) fn from_policy(bytes: &[u8]) -> Result<Self> {
        if bytes == POLICY {
            Ok(Self::Arch)
        } else if bytes == DEBIAN_POLICY {
            Ok(Self::DebianX86_64)
        } else {
            Err(REFUSED)
        }
    }
    pub(super) fn policy_kind(self) -> Kind {
        match self {
            Self::Arch => Kind::Policy,
            Self::DebianX86_64 => Kind::DebianPolicy,
        }
    }
    pub(super) fn helper_kind(self) -> Kind {
        match self {
            Self::Arch => Kind::Helper,
            Self::DebianX86_64 => Kind::DebianHelper,
        }
    }
    pub(super) fn edges(self) -> &'static [(usize, &'static str)] {
        match self {
            Self::Arch => &[
                (0, "etc"),
                (1, "pam.d"),
                (0, "usr"),
                (3, "lib"),
                (4, "security"),
                (3, "bin"),
            ],
            Self::DebianX86_64 => &[
                (0, "etc"),
                (1, "pam.d"),
                (0, "usr"),
                (3, "lib"),
                (4, "x86_64-linux-gnu"),
                (5, "security"),
                (3, "sbin"),
            ],
        }
    }
    pub(super) fn module_index(self) -> usize {
        match self {
            Self::Arch => 5,
            Self::DebianX86_64 => 6,
        }
    }
    pub(super) fn helper_index(self) -> usize {
        match self {
            Self::Arch => 6,
            Self::DebianX86_64 => 7,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_policy_selects_one_layout_and_rejects_every_changed_byte() {
        for policy in [POLICY, DEBIAN_POLICY] {
            assert!(Layout::from_policy(policy).is_ok());
            for index in 0..policy.len() {
                let mut changed = policy.to_vec();
                changed[index] ^= 1;
                assert!(Layout::from_policy(&changed).is_err());
            }
            assert!(Layout::from_policy(&policy[..policy.len() - 1]).is_err());
            let mut extra = policy.to_vec();
            extra.push(b'\n');
            assert!(Layout::from_policy(&extra).is_err());
        }
        let mut mixed = POLICY
            .split_inclusive(|b| *b == b'\n')
            .next()
            .unwrap()
            .to_vec();
        mixed.extend_from_slice(
            DEBIAN_POLICY
                .split_inclusive(|b| *b == b'\n')
                .nth(1)
                .unwrap(),
        );
        assert!(Layout::from_policy(&mixed).is_err());
    }
}
