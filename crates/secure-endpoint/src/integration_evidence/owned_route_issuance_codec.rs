//! Private issuer ledger; never a network schema or external ciphertext ingress.
use super::owned_dm::OwnedSender;
use super::owned_route_issuance::{OwnedRouteIssueQueryV1, rejected};
use super::recovery_delete::{device_commitment, identity_commitment};
use super::{
    EncodedRouteBundleV1, EvidenceStorageKeys, OlmOneTimePrekeyBundleV1, aead_open,
    decode_canonical_olm_one_time_prekey_v1, encode_canonical_olm_one_time_prekey_v1,
    owned_prekeys, sealed_value_nonce,
};
use crate::{EndpointError, ExpiryBucket, OpaqueRouteHandle, RouteDirection};
use sha2::{Digest, Sha256};
use wobbegong_secure_repository::{
    MAX_STORED_ROUTE_BYTES_V1, OpaqueStateHandle, RepositoryContractModel,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(super) struct Scope {
    pub(super) id: OpaqueStateHandle,
    pub(super) local: OpaqueStateHandle,
    pub(super) device: OpaqueStateHandle,
    pub(super) peer: OpaqueStateHandle,
}
pub(super) fn scope(
    owner: &OwnedSender<'_>,
    query: &OwnedRouteIssueQueryV1,
) -> Result<Scope, EndpointError> {
    let root = owner.history.current_manifest().manifest().identity_root();
    let mut hash = Sha256::new();
    hash.update(b"wobbegong.issued-route.scope.v1\0");
    hash.update(root.to_bytes());
    hash.update(owner.device.to_bytes());
    hash.update(query.peer.identity_root().to_bytes());
    hash.update(query.device.to_bytes());
    hash.update([match query.direction {
        RouteDirection::Outbound => 0,
        RouteDirection::Inbound => 1,
    }]);
    Ok(Scope {
        id: OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()).map_err(|_| rejected())?,
        local: identity_commitment(root)?,
        device: device_commitment(owner.device)?,
        peer: identity_commitment(query.peer.identity_root())?,
    })
}
pub(super) fn aad(
    model: &RepositoryContractModel,
    scope: Scope,
    epoch: u64,
    commitment: OpaqueStateHandle,
) -> Vec<u8> {
    let mut data = b"wobbegong.issued-route.sealed.v1\0".to_vec();
    data.extend_from_slice(&model.anchor().writer_epoch().as_bytes());
    for v in [scope.id, scope.local, scope.device, scope.peer] {
        data.extend_from_slice(&v.as_bytes());
    }
    data.extend_from_slice(&epoch.to_be_bytes());
    data.extend_from_slice(&commitment.as_bytes());
    data
}
pub(super) struct Retained {
    pub(super) intent: [u8; 32],
    pub(super) handle: OpaqueRouteHandle,
    pub(super) expiry: ExpiryBucket,
    pub(super) bootstrap: Option<OlmOneTimePrekeyBundleV1>,
    pub(super) bundle: EncodedRouteBundleV1,
}
pub(super) fn encode(value: &Retained) -> Result<Zeroizing<Vec<u8>>, EndpointError> {
    let mut out = Zeroizing::new(b"WBGIR001".to_vec());
    out.extend_from_slice(&value.intent);
    out.extend_from_slice(&value.handle.to_bytes());
    out.extend_from_slice(&value.expiry.get().to_be_bytes());
    let prekey = value
        .bootstrap
        .as_ref()
        .map(encode_canonical_olm_one_time_prekey_v1)
        .transpose()
        .map_err(|_| rejected())?;
    for bytes in [
        prekey.as_ref().map_or(&[][..], |p| p.as_bytes()),
        value.bundle.as_bytes(),
    ] {
        let len = u16::try_from(bytes.len()).map_err(|_| rejected())?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(bytes);
    }
    if out.len() + 29 > MAX_STORED_ROUTE_BYTES_V1 {
        return Err(rejected());
    }
    Ok(out)
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], EndpointError> {
        if n > self.0.len() {
            return Err(rejected());
        }
        let (value, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], EndpointError> {
        self.take(N)?.try_into().map_err(|_| rejected())
    }
    fn bytes(&mut self, bound: usize) -> Result<&'a [u8], EndpointError> {
        let len = usize::from(u16::from_be_bytes(self.array()?));
        if len > bound {
            return Err(rejected());
        }
        self.take(len)
    }
}
fn decode(bytes: &[u8]) -> Result<Retained, EndpointError> {
    let mut r = Reader(bytes);
    if r.take(8)? != b"WBGIR001" {
        return Err(rejected());
    }
    let intent = r.array()?;
    let handle = r.array()?;
    if handle == [0; 32] {
        return Err(rejected());
    }
    let expiry = ExpiryBucket::new(u64::from_be_bytes(r.array()?)).map_err(|_| rejected())?;
    let prekey = r.bytes(512)?;
    let bootstrap = if prekey.is_empty() {
        None
    } else {
        Some(
            decode_canonical_olm_one_time_prekey_v1(prekey, 512)
                .map_err(|_| rejected())?
                .to_bundle(),
        )
    };
    let bundle = EncodedRouteBundleV1::retained(r.bytes(MAX_STORED_ROUTE_BYTES_V1)?.to_vec())
        .map_err(|_| rejected())?;
    if !r.0.is_empty() {
        return Err(rejected());
    }
    Ok(Retained {
        intent,
        handle: OpaqueRouteHandle::from_bytes(handle),
        expiry,
        bootstrap,
        bundle,
    })
}
// Old manifests, expiry and consumed keys do not reset this authenticated floor.
// Only the issue path may project usable output after current intent/key checks.
pub(super) fn load(
    model: &RepositoryContractModel,
    scope: Scope,
    query: &OwnedRouteIssueQueryV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Option<Retained>, EndpointError> {
    let Some(record) = model.stored_route_v1(scope.id) else {
        return Ok(None);
    };
    if record.local_identity() != scope.local
        || record.local_device() != scope.device
        || record.peer_identity() != scope.peer
        || !model.has_state_aead_nonce(record.nonce())
        || sealed_value_nonce(record.sealed())? != record.nonce()
        || record.sealed().as_bytes().len() > MAX_STORED_ROUTE_BYTES_V1
    {
        return Err(rejected());
    }
    let bytes = Zeroizing::new(aead_open(
        keys.ratchet,
        record.sealed().as_bytes(),
        &aad(model, scope, record.epoch(), record.commitment()),
    )?);
    let value = decode(&bytes)?;
    let outer =
        super::route_bundle_wire::decode_outer(value.bundle.as_bytes(), MAX_STORED_ROUTE_BYTES_V1)
            .map_err(|_| rejected())?;
    if outer.header.epoch != record.epoch()
        || outer.header.direction != query.direction
        || outer.header.expiry != value.expiry
    {
        return Err(rejected());
    }
    if let Some(bundle) = &value.bootstrap
        && !model.has_replay_claim(owned_prekeys::route_publication_claim(bundle)?)
    {
        return Err(rejected());
    }
    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn issuer_codec_refuses_truncation_trailing_fields_zero_handles_and_oversized_state() {
        use crate::integration_evidence::route_bundle_wire::{Header, encode_outer};
        // Structural bytes only: no signature, HPKE opening or authority claimed.
        let header = Header {
            recipient_key: [91; 32],
            epoch: 1,
            direction: RouteDirection::Outbound,
            expiry: ExpiryBucket::new(900).unwrap(),
        };
        let mut value = Retained {
            intent: [92; 32],
            handle: OpaqueRouteHandle::from_bytes([93; 32]),
            expiry: header.expiry,
            bootstrap: None,
            bundle: EncodedRouteBundleV1::retained(encode_outer(&header, &[94; 80])).unwrap(),
        };
        let bytes = encode(&value).unwrap();
        assert_eq!(
            encode(&decode(&bytes).unwrap()).unwrap().as_slice(),
            bytes.as_slice()
        );
        for cut in 0..bytes.len() {
            assert!(decode(&bytes[..cut]).is_err());
        }
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_err());
        let mut zero = bytes.to_vec();
        zero[40..72].fill(0);
        assert!(decode(&zero).is_err());
        let mut oversized = bytes.to_vec();
        oversized[80..82].copy_from_slice(&513_u16.to_be_bytes());
        assert!(decode(&oversized).is_err());
        value.bundle = EncodedRouteBundleV1::retained(encode_outer(&header, &[94; 2048])).unwrap();
        assert!(encode(&value).is_err());
    }
}
