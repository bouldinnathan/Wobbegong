//! Local controls for first contacts and pushed space additions. No
//! sender list, policy or usage counter is sent to the routing layer.
use super::*;

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum RequestChange {
    Limits { hourly: u32, daily: u32 },
    Block { block_account: String },
    Unblock { unblock_account: String },
}

impl DaemonCore {
    pub(crate) async fn request_limits(
        &self,
        change: Option<RequestChange>,
        paired_generation: Option<u64>,
    ) -> Result<serde_json::Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if paired_generation
            .is_some_and(|generation| generation != *self.vault_lock_generation.borrow())
        {
            return Err(DaemonError::VaultLocked);
        }
        let sender = |input: &str, blocked| -> Result<()> {
            let id = AccountId::from_wbg0_string(input)
                .map_err(|_| DaemonError::InvalidInput("invalid sender ID".into()))?;
            if id == rt.account_id || id.to_wbg0_string() != input {
                return Err(DaemonError::InvalidInput(
                    "select another account ID".into(),
                ));
            }
            rt.vault.set_request_sender_blocked(input, blocked)?;
            Ok(())
        };
        match change {
            Some(RequestChange::Limits { hourly, daily }) => {
                rt.vault.set_request_limits(hourly, daily)?
            }
            Some(RequestChange::Block { block_account }) => {
                sender(&block_account, true)?;
                self.emit_event("space_invitations_changed", json!({}));
            }
            Some(RequestChange::Unblock { unblock_account }) => sender(&unblock_account, false)?,
            None => {}
        }
        let (hourly, daily) = rt.vault.request_limits()?;
        Ok(json!({
            "hourly": hourly, "daily": daily,
            "blocked_senders": rt.vault.blocked_request_senders()?,
        }))
    }

    // Check before trying an offer's relay hints. The atomic commit checks
    // again in case another browser blocked the sender during network I/O.
    pub(super) async fn check_new_contact(
        &self,
        id: &str,
        session: &watch::Receiver<()>,
    ) -> Result<()> {
        let guard = self.unlocked.lock().await;
        require_vault_session(session)?;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        rt.check_request_sender(id)
    }
}

impl UnlockedRuntime {
    pub(crate) fn check_request_sender(&self, id: &str) -> Result<()> {
        self.ensure_dm_allowed(id)?;
        if self.vault.request_sender_blocked(id)? && self.vault.get_contact(id)?.is_none() {
            return Err(VaultError::RequestSenderBlocked.into());
        }
        Ok(())
    }
}
