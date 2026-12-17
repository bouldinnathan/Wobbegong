//! Bounded same-source account description, never authentication or permission.
use super::{Binding, NativeLogindErrorV1, OwnedValue, value};
use std::collections::HashMap;

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;

// Fixed storage, no normalization and no public caller-selected constructor.
// The deliberately narrow syntax matches the current PAM/prompt input contract;
// unsupported account spellings refuse instead of silently changing the account.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct AccountName {
    bytes: [u8; 64],
    length: u8,
}
impl AccountName {
    pub(super) fn from_properties(values: &HashMap<String, OwnedValue>) -> Result<Self> {
        Self::parse(<&str>::try_from(value(values, "Name")?).map_err(|_| LOST)?)
    }

    pub(super) fn parse(name: &str) -> Result<Self> {
        let name = name.as_bytes();
        if name.is_empty()
            || name.len() > 64
            || !(name[0].is_ascii_alphabetic() || name[0] == b'_')
            || !name
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            return Err(LOST);
        }
        let mut bytes = [0; 64];
        bytes[..name.len()].copy_from_slice(name);
        Ok(Self {
            bytes,
            length: u8::try_from(name.len()).map_err(|_| LOST)?,
        })
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }
}

// Not a capability: only the concrete source adapter constructs/forwards this
// description after actual membership checks. Nothing exports it to the GUI.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super) struct SessionAccount {
    uid: u32,
    name: AccountName,
}
impl SessionAccount {
    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    pub(in super::super) fn uid(&self) -> u32 {
        self.uid
    }

    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    pub(in super::super) fn username(&self) -> Result<&str> {
        std::str::from_utf8(self.name.bytes()).map_err(|_| LOST)
    }

    pub(super) fn from_binding(binding: &Binding) -> Result<Self> {
        if matches!(binding.uid, 0 | u32::MAX) {
            return Err(LOST);
        }
        Ok(Self {
            uid: binding.uid,
            name: binding.incarnation.as_ref().ok_or(LOST)?.account,
        })
    }

    pub(super) fn matches_uid(&self, uid: u32) -> bool {
        self.uid == uid
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_account_name_preserves_exact_bytes_and_fixed_bounds() {
        for name in ["a", "_", "Fixture_User-7", &"x".repeat(64)] {
            let parsed = AccountName::parse(name).unwrap();
            assert_eq!(parsed.bytes(), name.as_bytes());
            assert!(
                parsed.bytes[usize::from(parsed.length)..]
                    .iter()
                    .all(|b| *b == 0)
            );
        }
        assert!(AccountName::parse("User").unwrap() != AccountName::parse("user").unwrap());
        assert!(AccountName::parse("ab").unwrap() != AccountName::parse("ab0").unwrap());
    }

    #[test]
    fn session_account_name_refuses_unsupported_inputs_without_normalization() {
        for name in [
            "",
            "0user",
            "-user",
            " user",
            "user ",
            "user.name",
            "user$",
            "user@host",
            "user/root",
            "user\\root",
            "user\0",
            "user\n",
            "usér",
            &"x".repeat(65),
        ] {
            assert!(AccountName::parse(name).is_err());
        }
    }

    #[test]
    fn session_account_name_requires_exact_present_string_property() {
        let mut values = HashMap::new();
        assert!(AccountName::from_properties(&values).is_err());
        for invalid in [
            OwnedValue::from(1000_u32),
            OwnedValue::from(false),
            OwnedValue::try_from(zbus::wire::Variant::from(vec!["fixture"])).unwrap(),
        ] {
            values.insert("Name".into(), invalid);
            assert!(AccountName::from_properties(&values).is_err());
        }
        values.insert(
            "Name".into(),
            OwnedValue::try_from(zbus::wire::Variant::from("fixture")).unwrap(),
        );
        assert_eq!(
            AccountName::from_properties(&values).unwrap().bytes(),
            b"fixture"
        );
    }

    #[test]
    fn session_account_equality_requires_both_uid_and_exact_name() {
        let a = SessionAccount {
            uid: 1000,
            name: AccountName::parse("fixture").unwrap(),
        };
        let mut b = a;
        assert!(a == b && a.matches_uid(1000));
        b.uid = 1001;
        assert!(a != b && !a.matches_uid(b.uid));
        b = a;
        b.name = AccountName::parse("Fixture").unwrap();
        assert!(a != b);
    }
}
