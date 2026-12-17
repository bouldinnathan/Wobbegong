//! `Argon2id` key derivation and CSPRNG helpers for `SQLCipher` and backups.

use crate::error::{Result, VaultError};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

/// Salt length in bytes for `vault.salt`.
pub const VAULT_SALT_LEN: usize = 16;

/// `Argon2id` memory cost in KiB (`19_456` KiB = 19 MiB, OWASP / `WBG0` baseline).
pub const ARGON2_M_COST_KIB: u32 = 19_456;

/// `Argon2id` time cost (iterations).
pub const ARGON2_T_COST: u32 = 2;

/// `Argon2id` parallelism degree (lanes).
pub const ARGON2_P_COST: u32 = 1;

/// Derived symmetric key length in bytes (256-bit key).
pub const DERIVED_KEY_LEN: usize = 32;

/// Derives a 32-byte key from `passphrase` and a 16-byte `salt` using `Argon2id`
/// (`m_cost = 19456`, `t_cost = 2`, `p_cost = 1`).
///
/// The returned key is wrapped in [`Zeroizing`] so its stack/heap copies are wiped
/// on drop.
///
/// # Errors
///
/// Returns [`VaultError::Crypto`] if `Argon2id` parameter setup or hashing fails.
pub fn derive_vault_key(
    passphrase: &[u8],
    salt: &[u8; VAULT_SALT_LEN],
) -> Result<Zeroizing<[u8; DERIVED_KEY_LEN]>> {
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(DERIVED_KEY_LEN),
    )
    .map_err(|err| VaultError::Crypto(format!("invalid Argon2id params: {err}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = Zeroizing::new([0u8; DERIVED_KEY_LEN]);
    argon2
        .hash_password_into(passphrase, salt, &mut *derived)
        .map_err(|err| VaultError::Crypto(format!("Argon2id derivation failed: {err}")))?;
    Ok(derived)
}

/// Formats a raw 32-byte key as a `SQLCipher` hex key specifier (`x'<64-hex>'`)
/// inside a [`Zeroizing<String>`] buffer.
pub(crate) fn format_sqlcipher_raw_key(key: &[u8; DERIVED_KEY_LEN]) -> Zeroizing<String> {
    let mut encoded = Zeroizing::new(String::with_capacity(3 + DERIVED_KEY_LEN * 2));
    encoded.push_str("x'");
    encoded.push_str(&hex::encode(key));
    encoded.push('\'');
    encoded
}

/// Fills `buf` with OS CSPRNG bytes via `getrandom`.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|err| VaultError::Crypto(format!("OS CSPRNG failure: {err}")))
}

/// Generates a fresh 16-byte random salt.
///
/// # Errors
///
/// Returns [`VaultError::Crypto`] if the OS CSPRNG fails.
pub fn generate_salt() -> Result<[u8; VAULT_SALT_LEN]> {
    let mut salt = [0u8; VAULT_SALT_LEN];
    fill_random(&mut salt)?;
    Ok(salt)
}
