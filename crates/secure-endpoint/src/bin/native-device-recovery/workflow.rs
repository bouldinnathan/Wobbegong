//! Shared native account recovery operations for the terminal and Wayland entry points.
use super::format::{self, ConfiguredRole};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    time::{SystemTime, UNIX_EPOCH},
};
use wobbegong_secure_endpoint::integration_evidence::{
    NativeFirstDeviceSessionV1, NativeRecoveredDeviceSessionV1, NativeRecoveryTargetSessionV2,
    RegisteredRecoveryTargetReviewV2, decode_recovery_transfer_file_v2,
    review_registered_recovery_v2,
};
use wobbegong_secure_endpoint::review_recovery_candidate_v2;
use wobbegong_secure_identity::{DeviceId, SafetyCode};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1, DecodeLimits, RecoverySelectionV1,
    decode_canonical_recovery_offer_v1, encode_recovery_selection_v1, recovery_claim_v1,
};
use wobbegong_secure_repository_linux::NativeRepositoryConfig;

pub(super) type Result<T> = std::result::Result<T, &'static str>;

pub(super) struct Approval {
    pub(super) account_code: SafetyCode,
    pub(super) transfer_digest: [u8; 32],
}

#[derive(Clone)]
pub(super) struct History {
    pub(super) first: u64,
    pub(super) last: u64,
    pub(super) conversations: Vec<[u8; 32]>,
}

impl History {
    fn selection(self, offer: &CanonicalRecoveryOfferV1) -> Result<CanonicalRecoverySelectionV1> {
        let claim = recovery_claim_v1(offer).map_err(|_| "Invalid offer binding.")?;
        let selection = RecoverySelectionV1::new(claim, self.conversations, self.first, self.last)
            .map_err(|_| "Invalid receipt range or conversation selection.")?;
        encode_recovery_selection_v1(&selection).map_err(|_| "Invalid history selection.")
    }
}

pub(super) async fn open_source(
    profile: NativeRepositoryConfig,
) -> Result<NativeFirstDeviceSessionV1> {
    let mut owner = NativeFirstDeviceSessionV1::locked();
    owner
        .unlock(profile)
        .await
        .map_err(|_| "Could not unlock the native account in the Linux keyring.")?;
    Ok(owner)
}

pub(super) async fn make_offer(
    profile: NativeRepositoryConfig,
    create: bool,
) -> Result<([u8; 32], Vec<u8>)> {
    let current = current_bucket()?;
    let target = if create {
        NativeRecoveryTargetSessionV2::create(profile, current).await
    } else {
        NativeRecoveryTargetSessionV2::resume(profile, current).await
    }.map_err(|_| "Could not open the replacement offer. Use a fresh target or resume the original pending offer.")?;
    let offer = target.offer();
    if offer.offer().expiry() <= current {
        return Err(
            "This offer has expired. Create a fresh replacement vault for another attempt.",
        );
    }
    Ok((
        offer.offer().pending_device().to_bytes(),
        offer.as_bytes().to_vec(),
    ))
}

pub(super) struct SourceReview {
    pub(super) device: [u8; 32],
    #[allow(dead_code)] // The terminal reports the full code during review.
    pub(super) account_code: SafetyCode,
    pub(super) selection: Option<CanonicalRecoverySelectionV1>,
}

pub(super) enum SourceRecovery {
    Review(SourceReview),
    Transfer {
        account_code: SafetyCode,
        file: Vec<u8>,
    },
}

pub(super) async fn source_recovery(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    approved_device: Option<[u8; 32]>,
    history: Option<History>,
    file: &[u8],
) -> Result<SourceRecovery> {
    let offer = decode_canonical_recovery_offer_v1(file, DecodeLimits::default())
        .map_err(|_| "The replacement offer is invalid.")?;
    let selection = history.map(|scope| scope.selection(&offer)).transpose()?;
    let offered_device = offer.offer().pending_device().to_bytes();
    if approved_device.is_some_and(|id| id != offered_device) {
        return Err("The offer is for a different replacement device.");
    }
    let exported = match role {
        ConfiguredRole::FirstDevice => {
            let mut owner = open_source(profile).await?;
            let current = current_bucket()?;
            if approved_device.is_none() {
                let account = if let Some(ref selection) = selection {
                    owner
                        .review_registered_recovery_v2(current, &offer, selection)
                        .await
                        .map_err(|_| "The selected recovery offer is unavailable.")?
                        .identity_root()
                } else {
                    owner
                        .review_account_only_recovery_v2(current, &offer)
                        .await
                        .map_err(|_| "The account-only recovery offer is unavailable.")?
                        .identity_root()
                };
                return Ok(SourceRecovery::Review(SourceReview {
                    device: offered_device,
                    account_code: account.safety_code(),
                    selection,
                }));
            }
            if let Some(ref selection) = selection {
                owner
                    .export_selected_history_v2(current, &offer, selection)
                    .await
                    .map_err(|_| ())
            } else {
                owner
                    .export_account_only_v2(current, &offer)
                    .await
                    .map_err(|_| ())
            }
        }
        ConfiguredRole::RecoveredDevice => {
            let mut owner = open_recovered(profile).await?;
            if approved_device.is_none() {
                let history = owner
                    .identity_history()
                    .await
                    .map_err(|_| "Could not read the recovered account history.")?;
                let device = owner
                    .local_device()
                    .await
                    .map_err(|_| "Could not identify the recovered device.")?;
                let current = current_bucket()?;
                let account = if let Some(ref selection) = selection {
                    review_registered_recovery_v2(&history, device, current, &offer, selection)
                        .map_err(
                            |_| "The selected offer requires an unlocked recovery-capable device.",
                        )?
                        .identity_root()
                } else {
                    review_recovery_candidate_v2(&history, device, current, &offer)
                        .map_err(|_| "The offer requires an unlocked recovery-capable device.")?
                        .identity_root()
                };
                return Ok(SourceRecovery::Review(SourceReview {
                    device: offered_device,
                    account_code: account.safety_code(),
                    selection,
                }));
            }
            owner
                .export_recovery_with_authority_v2(current_bucket()?, &offer, selection.as_ref())
                .await
                .map_err(|_| ())
        }
    }
    .map_err(|_| "The trusted device could not approve this exact offer and history selection.")?;
    let account = exported
        .successor_history()
        .current_manifest()
        .manifest()
        .identity_root();
    let file = exported
        .encode_transfer_file()
        .map_err(|_| "Could not encode the sealed transfer.")?;
    Ok(SourceRecovery::Transfer {
        account_code: account.safety_code(),
        file,
    })
}

pub(super) async fn open_recovered(
    profile: NativeRepositoryConfig,
) -> Result<NativeRecoveredDeviceSessionV1> {
    let mut owner = NativeRecoveredDeviceSessionV1::locked();
    owner
        .unlock(profile)
        .await
        .map_err(|_| "No installed replacement account could be opened.")?;
    Ok(owner)
}

const DEVICE_LIST_UNAVAILABLE: &str = "Could not read the current signed device list.";

#[cfg(feature = "native-device-recovery-desktop")]
pub(super) struct RevocableDevices {
    pub(super) digest: [u8; 32],
    pub(super) devices: Vec<DeviceId>,
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    pub(super) revoked: Vec<DeviceId>,
}

#[cfg(feature = "native-device-recovery-desktop")]
pub(super) async fn review_revocable_devices(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
) -> Result<RevocableDevices> {
    let (local, history) = match role {
        ConfiguredRole::FirstDevice => {
            let history = open_source(profile)
                .await?
                .identity_history()
                .await
                .map_err(|_| DEVICE_LIST_UNAVAILABLE)?;
            (history.genesis_manifest().genesis_device(), history)
        }
        ConfiguredRole::RecoveredDevice => {
            let mut owner = open_recovered(profile).await?;
            let local = owner
                .local_device()
                .await
                .map_err(|_| DEVICE_LIST_UNAVAILABLE)?;
            let history = owner
                .identity_history()
                .await
                .map_err(|_| DEVICE_LIST_UNAVAILABLE)?;
            (local, history)
        }
    };
    let manifest = history.current_manifest().manifest();
    if !manifest
        .device(local)
        .is_some_and(|device| device.is_recovery_capable())
    {
        return Err("Open this account from a recovery-capable device to revoke a lost device.");
    }
    let devices = manifest
        .devices()
        .filter_map(|(id, device)| (*id != local && !device.is_revoked()).then_some(*id))
        .collect();
    Ok(RevocableDevices {
        digest: Sha256::digest(history.as_bytes()).into(),
        devices,
        #[cfg(feature = "native-device-recovery-quic-evidence")]
        revoked: manifest
            .devices()
            .filter_map(|(id, device)| device.is_revoked().then_some(*id))
            .collect(),
    })
}

pub(super) async fn revoke_lost_device(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    lost: DeviceId,
    reviewed: Option<[u8; 32]>,
) -> Result<CanonicalIdentityHistoryV2> {
    let refused = "Could not revoke that device. Select another device from the signed list using a recovery-capable profile.";
    match role {
        ConfiguredRole::FirstDevice => {
            let mut owner = open_source(profile).await?;
            if let Some(digest) = reviewed {
                check_reviewed_devices(
                    owner
                        .identity_history()
                        .await
                        .map_err(|_| DEVICE_LIST_UNAVAILABLE)?,
                    digest,
                )?;
            }
            owner.revoke_lost_device_v2(lost).await.map_err(|_| refused)
        }
        ConfiguredRole::RecoveredDevice => {
            let mut owner = open_recovered(profile).await?;
            if let Some(digest) = reviewed {
                check_reviewed_devices(
                    owner
                        .identity_history()
                        .await
                        .map_err(|_| DEVICE_LIST_UNAVAILABLE)?,
                    digest,
                )?;
            }
            owner.revoke_lost_device_v2(lost).await.map_err(|_| refused)
        }
    }
}

fn check_reviewed_devices(history: CanonicalIdentityHistoryV2, digest: [u8; 32]) -> Result<()> {
    let current: [u8; 32] = Sha256::digest(history.as_bytes()).into();
    if current != digest {
        return Err("The signed device list changed. Review it again before revoking a device.");
    }
    Ok(())
}

pub(super) enum TargetRecovery {
    Review {
        review: RegisteredRecoveryTargetReviewV2,
        digest: [u8; 32],
    },
    Installed {
        messages: u32,
        deletions: u32,
    },
}

pub(super) async fn target_recovery(
    profile: NativeRepositoryConfig,
    approval: Option<Approval>,
    file: &[u8],
) -> Result<TargetRecovery> {
    let digest: [u8; 32] = Sha256::digest(file).into();
    if approval
        .as_ref()
        .is_some_and(|approval| approval.transfer_digest != digest)
    {
        return Err(
            "The file differs from the reviewed transfer. Review this file before confirming it.",
        );
    }
    let mut target = NativeRecoveryTargetSessionV2::open_pending(profile).await
        .map_err(|_| "No pending recovery offer could be opened. Use status if the transfer may already have been installed.")?;
    let chunks = decode_recovery_transfer_file_v2(file, target.offer())
        .map_err(|_| "The transfer is invalid or belongs to a different offer.")?;
    let current = current_bucket()?;
    let review = target
        .review(current, &chunks)
        .await
        .map_err(|_| "The replacement could not authenticate or review this transfer.")?;
    if let Some(approval) = approval {
        let installed = target.confirm_with_account_code(current_bucket()?, &review, approval.account_code, &chunks).await
            .map_err(|_| "Recovery was refused. Verify the trusted account code, or use status to check an uncertain installation.")?;
        Ok(TargetRecovery::Installed {
            messages: installed.imported_live_items(),
            deletions: installed.imported_tombstones(),
        })
    } else {
        Ok(TargetRecovery::Review { review, digest })
    }
}

pub(super) fn current_bucket() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs() / 300)
        .filter(|bucket| *bucket != 0)
        .ok_or("Could not read the local recovery clock.")
}

pub(super) fn parse_hex(value: &str) -> Result<[u8; 32]> {
    format::hex32(value).map_err(|_| "Use a full 64-digit lowercase hexadecimal value.")
}

pub(super) fn hex(bytes: &[u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in bytes {
        // Writing to a String cannot fail.
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}
