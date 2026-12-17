//! Fresh local transport credentials, never process or human authorization.
use crate::TlsPeerMaterialV1;
use core::fmt;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, PKCS_ED25519,
};
use std::{
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    vec,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

const CERTIFICATE_SECONDS: i64 = 600;
const BACKDATE_SECONDS: i64 = 60;
const ISSUE_SECONDS: u64 = 5;
const SERVER_NAME: &str = "wobbegong.invalid";

/// Content-free issuance refusal; no keys, names, timestamps or backend errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TlsIssuerErrorV1;
impl fmt::Display for TlsIssuerErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secure client credential issuance unavailable")
    }
}
impl core::error::Error for TlsIssuerErrorV1 {}
type Result<T> = core::result::Result<T, TlsIssuerErrorV1>;

#[path = "local_identity.rs"]
mod local_identity;
pub use local_identity::{LocalTlsIdentityV1, TlsPublicIdentityV1};

/// One fresh, non-cloneable core/GUI transport-material pair and attachment ID.
///
/// This creates no process, identity, profile or native permit. A trusted launcher
/// must still bind and exclusively deliver each role to its admitted process.
/// No raw credential, certificate, key, persistence or caller seed API is exposed.
pub struct IssuedTlsMaterialV1 {
    core: TlsPeerMaterialV1,
    gui: TlsPeerMaterialV1,
    attachment: [u8; 16],
}
impl IssuedTlsMaterialV1 {
    /// Generate three independent Ed25519 keys, a per-pair root and two role leaves.
    ///
    /// Only OS entropy and the local clock are used. Certificates contain fixed
    /// non-user labels, a core-only DNS SAN and role-specific server/client EKUs.
    /// They expire ten minutes after issuance, with one minute of backdating.
    /// The issuer key is not retained. Certificate expiry is a handshake check,
    /// not automatic revocation of an already established connection.
    ///
    /// Synchronous initialization belongs before active channel/native deadlines.
    /// A result is withheld after an observed five-second issuance overrun or
    /// a final wall-clock sample earlier than the initial sample. Intermediate
    /// clock changes are not observed; this cannot interrupt a blocked OS syscall.
    /// # Errors
    /// Clock, entropy, zero attachment, key collision, certificate or size failure.
    /// No deterministic fallback, imported key, default fixture or partial result.
    pub fn new() -> Result<Self> {
        let started = Instant::now();
        let before = unix_time()?;
        let seconds = i64::try_from(before.as_secs()).map_err(|_| TlsIssuerErrorV1)?;
        let material = issue_at(seconds, fresh_key, fill_attachment)?;
        complete_in_time(before, unix_time()?, started.elapsed())?;
        Ok(material)
    }

    /// Consume into core material, GUI material and their shared attachment ID.
    ///
    /// The typed material keeps key bytes private. The caller still owns process
    /// provenance and protected bootstrap delivery; this is not a wire record.
    #[must_use]
    pub fn into_parts(self) -> (TlsPeerMaterialV1, TlsPeerMaterialV1, [u8; 16]) {
        (self.core, self.gui, self.attachment)
    }
}
impl fmt::Debug for IssuedTlsMaterialV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedTlsMaterialV1([redacted])")
    }
}

fn unix_time() -> Result<Duration> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TlsIssuerErrorV1)
}
#[cfg(test)]
fn unix_seconds() -> Result<i64> {
    i64::try_from(unix_time()?.as_secs()).map_err(|_| TlsIssuerErrorV1)
}
fn complete_in_time(before: Duration, after: Duration, elapsed: Duration) -> Result<()> {
    if after.checked_sub(before).ok_or(TlsIssuerErrorV1)? >= Duration::from_secs(ISSUE_SECONDS)
        || elapsed >= Duration::from_secs(ISSUE_SECONDS)
    {
        return Err(TlsIssuerErrorV1);
    }
    Ok(())
}
fn fresh_key() -> Result<Zeroizing<KeyPair>> {
    KeyPair::generate_for(&PKCS_ED25519)
        .map(Zeroizing::new)
        .map_err(|_| TlsIssuerErrorV1)
}
fn fill_attachment(output: &mut [u8; 16]) -> Result<()> {
    getrandom::fill(output).map_err(|_| TlsIssuerErrorV1)
}

fn parameters(now: i64, serial: u64, label: &'static str) -> Result<CertificateParams> {
    let mut params = CertificateParams::default();
    params.not_before = OffsetDateTime::from_unix_timestamp(
        now.checked_sub(BACKDATE_SECONDS).ok_or(TlsIssuerErrorV1)?,
    )
    .map_err(|_| TlsIssuerErrorV1)?;
    params.not_after = OffsetDateTime::from_unix_timestamp(
        now.checked_add(CERTIFICATE_SECONDS)
            .ok_or(TlsIssuerErrorV1)?,
    )
    .map_err(|_| TlsIssuerErrorV1)?;
    // Unique serials within a fresh one-pair issuer, not stable user identifiers.
    params.serial_number = Some(serial.into());
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, label);
    Ok(params)
}

// Injectable inputs are private fault-test seams, not a public provider/seed API.
fn issue_at(
    now: i64,
    mut key: impl FnMut() -> Result<Zeroizing<KeyPair>>,
    fill: impl FnOnce(&mut [u8; 16]) -> Result<()>,
) -> Result<IssuedTlsMaterialV1> {
    let mut root_params = parameters(now, 1, "Wobbegong ephemeral IPC issuer")?;
    root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];

    let mut core_params = parameters(now, 2, "Wobbegong ephemeral IPC core")?;
    core_params.is_ca = IsCa::ExplicitNoCa;
    core_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    core_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    core_params.subject_alt_names = vec![rcgen::SanType::DnsName(
        SERVER_NAME.try_into().map_err(|_| TlsIssuerErrorV1)?,
    )];
    let mut gui_params = parameters(now, 3, "Wobbegong ephemeral IPC GUI")?;
    gui_params.is_ca = IsCa::ExplicitNoCa;
    gui_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    gui_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

    let mut attachment = Zeroizing::new([0; 16]);
    fill(&mut attachment)?;
    if *attachment == [0; 16] {
        return Err(TlsIssuerErrorV1);
    }
    // Zeroizing covers rcgen's owned serialized DER. It does not attest erasure
    // of ring's internal signing state, allocator/OS copies or library temporaries.
    let root_key = key()?;
    let core_key = key()?;
    let gui_key = key()?;
    if root_key.algorithm() != &PKCS_ED25519
        || core_key.algorithm() != &PKCS_ED25519
        || gui_key.algorithm() != &PKCS_ED25519
        || root_key.public_key_raw() == core_key.public_key_raw()
        || root_key.public_key_raw() == gui_key.public_key_raw()
        || core_key.public_key_raw() == gui_key.public_key_raw()
    {
        return Err(TlsIssuerErrorV1);
    }
    let root = root_params
        .self_signed(&*root_key)
        .map_err(|_| TlsIssuerErrorV1)?;
    let issuer = Issuer::from_params(&root_params, &*root_key);
    let core = core_params
        .signed_by(&*core_key, &issuer)
        .map_err(|_| TlsIssuerErrorV1)?;
    let gui = gui_params
        .signed_by(&*gui_key, &issuer)
        .map_err(|_| TlsIssuerErrorV1)?;
    // Immediately guard every application-owned serialized private-key copy.
    let core_der = Zeroizing::new(core_key.serialize_der());
    let gui_der = Zeroizing::new(gui_key.serialize_der());
    let core_material = TlsPeerMaterialV1::new(core.der(), &core_der, root.der(), gui.der())
        .map_err(|_| TlsIssuerErrorV1)?;
    let gui_material = TlsPeerMaterialV1::new(gui.der(), &gui_der, root.der(), core.der())
        .map_err(|_| TlsIssuerErrorV1)?;
    Ok(IssuedTlsMaterialV1 {
        core: core_material,
        gui: gui_material,
        attachment: *attachment,
    })
}

#[cfg(test)]
#[path = "issuer_tests.rs"]
mod tests;
