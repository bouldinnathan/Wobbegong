//! Read the selected client's account and device pair for private mesh enrollment.

use super::{DaemonConfig, URL_SAFE_NO_PAD, send_ipc_request};
use base64::Engine as _;
use serde_json::Value;
use std::path::Path;
use std::process::ExitCode;
use wbg_crypto::IdentityDescriptor;

const UNLOCK: &str =
    "Start Wobbegong and unlock the selected chat profile, then run mesh enrollment again.";
const INVALID_ACCOUNT: &str =
    "Could not verify the current account. Check the selected profile before sharing its details.";

pub(super) fn enrollment(data_dir: &Path) -> Result<ExitCode, String> {
    let (200, status) =
        send_ipc_request(data_dir, "GET", "/api/v1/status", None).map_err(|_| UNLOCK)?
    else {
        return Err(UNLOCK.into());
    };
    let line = enrollment_line(&status, || {
        DaemonConfig::new(data_dir)
            .existing_hop_public_key()
            .ok()
            .flatten()
    })?;
    eprintln!(
        "Share this line privately with your mesh administrator. Verify both values together through a second trusted channel."
    );
    println!("{line}");
    Ok(ExitCode::SUCCESS)
}

fn enrollment_line(
    status: &Value,
    existing_device: impl FnOnce() -> Option<[u8; 32]>,
) -> Result<String, &'static str> {
    if !status["router"].is_null() || !status["relay_peer_spec"].is_null() {
        return Err("Select a chat profile for enrollment. For a router, use wbg router key.");
    }
    if status["unlocked"] != true || status["vault_exists"] != true {
        return Err(UNLOCK);
    }
    let account = &status["account"];
    // Decode and verify the self-signed identity. Compare its canonical ID
    // byte-for-byte so no other text from the status response reaches stdout.
    let identity = IdentityDescriptor::from_wbg0_string(
        account["identity_pk"].as_str().ok_or(INVALID_ACCOUNT)?,
    )
    .map_err(|_| INVALID_ACCOUNT)?;
    let id = identity.account_id().to_wbg0_string();
    if account["account_id"].as_str() != Some(id.as_str()) {
        return Err(INVALID_ACCOUNT);
    }
    let key = existing_device()
        .filter(|key| *key != [0; 32] && key[31] & 0x80 == 0)
        .ok_or("Could not read this profile's existing device key. Check the profile and its private file permissions.")?;
    Ok(format!("{id} {}", URL_SAFE_NO_PAD.encode(key)))
}

#[test]
fn mesh_enrollment_only_prints_a_verified_unlocked_pair() {
    let identity = wbg_crypto::IdentityKeyPair::from_seed(&[7; 32]).descriptor();
    let id = identity.account_id().to_wbg0_string();
    let mut status = serde_json::json!({
        "unlocked": true, "vault_exists": true,
        "account": {"alias":"private name", "account_id":id, "identity_pk":identity.to_wbg0_string().unwrap()}
    });
    let key = [3; 32];
    assert_eq!(
        enrollment_line(&status, || Some(key)).unwrap(),
        format!("{id} {}", URL_SAFE_NO_PAD.encode(key))
    );
    assert!(enrollment_line(&status, || None).is_err());
    status["unlocked"] = false.into();
    assert_eq!(enrollment_line(&status, || unreachable!()), Err(UNLOCK));
    status["unlocked"] = true.into();
    status["account"]["account_id"] = wbg_crypto::AccountId([8; 32]).to_wbg0_string().into();
    assert_eq!(
        enrollment_line(&status, || unreachable!()),
        Err(INVALID_ACCOUNT)
    );
}
