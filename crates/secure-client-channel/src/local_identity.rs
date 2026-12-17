//! Local private keys and public-only reciprocal trust, not peer admission.
use super::{
    BasicConstraints, ExtendedKeyUsagePurpose, Instant, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ED25519, Result, SERVER_NAME, TlsIssuerErrorV1, TlsPeerMaterialV1, Zeroizing,
    complete_in_time, fmt, fresh_key, parameters, unix_time,
};
use std::{vec, vec::Vec};

const MAX_PUBLIC_CERT_BYTES: usize = 4096;

/// Bounded public CA and leaf certificates; no private key or authorization.
///
/// These bytes are public trust metadata, not a transport or wire protocol.
/// A trusted caller must independently authenticate their process provenance.
/// Parsing this wrapper is not X.509 validation; the existing TLS verifier and
/// exact peer-leaf pin remain responsible for certificate/possession checks.
pub struct TlsPublicIdentityV1 {
    root: Vec<u8>,
    leaf: Vec<u8>,
}
impl TlsPublicIdentityV1 {
    /// Copy a public CA and leaf, each bounded to 1–4096 bytes.
    ///
    /// # Errors
    /// Empty, oversized or identical CA/leaf refuses before allocation.
    pub fn new(root_der: &[u8], leaf_der: &[u8]) -> Result<Self> {
        if [root_der, leaf_der]
            .iter()
            .any(|bytes| bytes.is_empty() || bytes.len() > MAX_PUBLIC_CERT_BYTES)
            || root_der == leaf_der
        {
            return Err(TlsIssuerErrorV1);
        }
        Ok(Self {
            root: root_der.to_vec(),
            leaf: leaf_der.to_vec(),
        })
    }

    /// Borrow the public trust-anchor certificate, never a private key.
    #[must_use]
    pub fn root_der(&self) -> &[u8] {
        &self.root
    }

    /// Borrow the public leaf certificate, never a private key.
    #[must_use]
    pub fn leaf_der(&self) -> &[u8] {
        &self.leaf
    }
}
impl fmt::Debug for TlsPublicIdentityV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsPublicIdentityV1([redacted])")
    }
}

/// One process-local role identity, retaining only its own private leaf key.
///
/// Generate inside the intended process after launch. Only public certificates
/// are exportable; root signing keys are dropped before return. This does not
/// prove process isolation, executable admission or erasure of backend/OS copies.
/// No raw private-key, caller seed, key-import, persistence or cloning API exists.
pub struct LocalTlsIdentityV1 {
    public: TlsPublicIdentityV1,
    key: Zeroizing<Vec<u8>>,
}
#[derive(Clone, Copy)]
enum LocalRole {
    Core,
    Gui,
    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
    AuthenticationBroker,
    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
    AuthenticationWorker,
    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
    ContactConfirmationCore,
    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
    ContactConfirmationPrompt,
}
impl LocalTlsIdentityV1 {
    /// Generate local core/server credentials from OS entropy.
    ///
    /// # Errors
    /// Clock, entropy, key, certificate, bound or issuance-deadline failure.
    /// No partial identity or deterministic fallback is returned.
    pub fn core() -> Result<Self> {
        Self::new(LocalRole::Core)
    }

    /// Generate local GUI/client credentials from OS entropy.
    ///
    /// # Errors
    /// Clock, entropy, key, certificate, bound or issuance-deadline failure.
    /// This does not grant the native GUI role or authenticate a human.
    pub fn gui() -> Result<Self> {
        Self::new(LocalRole::Gui)
    }

    /// Generate fresh process-local authentication broker/server credentials.
    /// This is key creation, not executable admission or human authentication.
    /// # Errors
    /// OS entropy, clock, issuance deadline or certificate generation failure.
    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
    pub fn authentication_broker() -> Result<Self> {
        Self::new(LocalRole::AuthenticationBroker)
    }

    /// Generate fresh process-local authentication worker/client credentials.
    /// No shared, imported or publicly extractable private key is provided.
    /// # Errors
    /// OS entropy, clock, issuance deadline or certificate generation failure.
    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
    pub fn authentication_worker() -> Result<Self> {
        Self::new(LocalRole::AuthenticationWorker)
    }

    fn new(role: LocalRole) -> Result<Self> {
        let started = Instant::now();
        let before = unix_time()?;
        let seconds = i64::try_from(before.as_secs()).map_err(|_| TlsIssuerErrorV1)?;
        let identity = issue_local_at(seconds, role, fresh_key)?;
        complete_in_time(before, unix_time()?, started.elapsed())?;
        Ok(identity)
    }

    /// Generate fresh process-local contact-comparison core/server credentials.
    /// Key creation does not admit a contact, process or human decision.
    /// # Errors
    /// OS entropy, clock, issuance deadline or certificate generation failure.
    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
    pub fn contact_confirmation_core() -> Result<Self> {
        Self::new(LocalRole::ContactConfirmationCore)
    }

    /// Generate fresh process-local contact-comparison prompt/client credentials.
    /// Private keys remain local; this does not authenticate a trusted surface.
    /// # Errors
    /// OS entropy, clock, issuance deadline or certificate generation failure.
    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
    pub fn contact_confirmation_prompt() -> Result<Self> {
        Self::new(LocalRole::ContactConfirmationPrompt)
    }

    /// Borrow only the public certificates for independently trusted provisioning.
    #[must_use]
    pub fn public_identity(&self) -> &TlsPublicIdentityV1 {
        &self.public
    }

    /// Consume local identity and supplied public peer pins into TLS material.
    ///
    /// Each peer may have its own independent private CA; no shared private key
    /// or CA signing service is required. Caller-supplied public material is not
    /// admitted process identity. TLS still checks role, certificates, exact pin,
    /// possession, attachment and cross-lane pairing before application release.
    /// # Errors
    /// Existing TLS material shape/size or identical-local/peer-leaf refusal.
    /// This checks no executable, human, native custody or bootstrap provenance.
    pub fn bind_peer(self, peer: TlsPublicIdentityV1) -> Result<TlsPeerMaterialV1> {
        let material = TlsPeerMaterialV1::new(
            self.public.leaf_der(),
            &self.key,
            peer.root_der(),
            peer.leaf_der(),
        )
        .map_err(|_| TlsIssuerErrorV1);
        // Finalization retires the supplied public provisioning record too.
        drop(peer);
        material
    }
}
impl fmt::Debug for LocalTlsIdentityV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LocalTlsIdentityV1([redacted])")
    }
}

// Private fault seam; public constructors always use the OS RNG and clock.
fn issue_local_at(
    now: i64,
    role: LocalRole,
    mut key: impl FnMut() -> Result<Zeroizing<KeyPair>>,
) -> Result<LocalTlsIdentityV1> {
    let mut root_params = parameters(now, 1, "Wobbegong ephemeral IPC issuer")?;
    root_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    root_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let mut leaf_params = match role {
        LocalRole::Core => parameters(now, 2, "Wobbegong ephemeral IPC core")?,
        LocalRole::Gui => parameters(now, 2, "Wobbegong ephemeral IPC GUI")?,
        #[cfg(feature = "tls-authentication-pair-v1-evidence")]
        LocalRole::AuthenticationBroker => parameters(now, 2, "Wobbegong authentication broker")?,
        #[cfg(feature = "tls-authentication-pair-v1-evidence")]
        LocalRole::AuthenticationWorker => parameters(now, 2, "Wobbegong authentication worker")?,
        #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
        LocalRole::ContactConfirmationCore => {
            parameters(now, 2, "Wobbegong contact comparison core")?
        }
        #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
        LocalRole::ContactConfirmationPrompt => {
            parameters(now, 2, "Wobbegong contact comparison prompt")?
        }
    };
    leaf_params.is_ca = IsCa::ExplicitNoCa;
    leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf_params.extended_key_usages = vec![match role {
        LocalRole::Core => ExtendedKeyUsagePurpose::ServerAuth,
        LocalRole::Gui => ExtendedKeyUsagePurpose::ClientAuth,
        #[cfg(feature = "tls-authentication-pair-v1-evidence")]
        LocalRole::AuthenticationBroker => ExtendedKeyUsagePurpose::ServerAuth,
        #[cfg(feature = "tls-authentication-pair-v1-evidence")]
        LocalRole::AuthenticationWorker => ExtendedKeyUsagePurpose::ClientAuth,
        #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
        LocalRole::ContactConfirmationCore => ExtendedKeyUsagePurpose::ServerAuth,
        #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
        LocalRole::ContactConfirmationPrompt => ExtendedKeyUsagePurpose::ClientAuth,
    }];
    if matches!(role, LocalRole::Core) {
        leaf_params.subject_alt_names = vec![rcgen::SanType::DnsName(
            SERVER_NAME.try_into().map_err(|_| TlsIssuerErrorV1)?,
        )];
    }
    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
    if matches!(role, LocalRole::AuthenticationBroker) {
        leaf_params.subject_alt_names = vec![rcgen::SanType::DnsName(
            "wobbegong-authentication.invalid"
                .try_into()
                .map_err(|_| TlsIssuerErrorV1)?,
        )];
    }
    let root_key = key()?;
    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
    if matches!(role, LocalRole::ContactConfirmationCore) {
        leaf_params.subject_alt_names = vec![rcgen::SanType::DnsName(
            "wobbegong-contact-confirmation.invalid"
                .try_into()
                .map_err(|_| TlsIssuerErrorV1)?,
        )];
    }
    let leaf_key = key()?;
    if root_key.algorithm() != &PKCS_ED25519
        || leaf_key.algorithm() != &PKCS_ED25519
        || root_key.public_key_raw() == leaf_key.public_key_raw()
    {
        return Err(TlsIssuerErrorV1);
    }
    let root = root_params
        .self_signed(&*root_key)
        .map_err(|_| TlsIssuerErrorV1)?;
    let issuer = Issuer::from_params(&root_params, &*root_key);
    let leaf = leaf_params
        .signed_by(&*leaf_key, &issuer)
        .map_err(|_| TlsIssuerErrorV1)?;
    let public = TlsPublicIdentityV1::new(root.der(), leaf.der())?;
    if leaf_key.serialized_der().is_empty() || leaf_key.serialized_der().len() > 4096 {
        return Err(TlsIssuerErrorV1);
    }
    // Both the retained application copy and rcgen's owned DER are guarded.
    // This is not an erasure assertion about the backend signing object.
    Ok(LocalTlsIdentityV1 {
        public,
        key: Zeroizing::new(leaf_key.serialize_der()),
    })
}

#[cfg(test)]
#[path = "local_identity_tests.rs"]
mod tests;
