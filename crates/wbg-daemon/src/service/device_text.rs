//! The private Android gateway and the Linux launch ticket have separate
//! permissions. Manual browser sessions and daemon IPC have neither.

use super::{
    DaemonCore, DaemonError, PassphraseRequest, Result, VaultDb, VaultStatus, network, unix_ms,
};
use crate::device_chat::{self, Command, Envelopes};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};
use wbg_crypto::AccountId;
use wbg_overlay::SealedEnvelope;
use wbg_vault::vault::device_link::{
    LinkState,
    chat::{
        Action, Endpoint, InboxDuration, InboxProposal, Outcome, PrivateInboxContacts,
        RetriedInbox,
        inbox::{InboxSignal, RetryReview, SignalStatus},
        live,
    },
};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Operation {
    SetOffline,
    SetPhoneOnly,
    RequestInbox,
    RenewInbox,
    SendRequestInbox,
    SendRenewalInbox,
    ReviewInbox,
    ReviewDeviceInbox,
    ReviewApprovalsInbox,
    ReviewChatApprovalsInbox,
    ReviewDestinationsInbox,
    StopDeliveryInbox,
    ApplyStopInbox,
    ApproveRenewalInbox,
    ForwardRequestInbox,
    ForwardRenewalInbox,
    AcceptRequestInbox,
    AcceptReceivedInbox,
    ReplaceInbox,
    DeliverInbox,
    FetchInbox,
    FinishInbox,
    CancelInbox,
    ApproveInbox,
    SendApprovalInbox,
    AcceptInbox,
    RetrySetupInbox,
    RetryConfirmationInbox,
    CheckInbox,
    ReceiveInbox,
    ForgetRouterInbox,
    RecoverInbox,
    ReplyInbox,
    StageInbox,
    QueueInbox,
    ReviewQueueInbox,
    StopSyncedRetryInbox,
    RemoveQueuedInbox,
    EditQueuedInbox,
    ReviewHistory,
    ReviewDeviceHistory,
    ShareHistory,
    StopHistory,
    SyncHistory,
    ForgetRouterHistory,
    DisconnectHistory,
    Request,
    Approve,
    Accept,
    Send,
    Read,
    Show,
    Retry,
    Revoke,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Request {
    #[zeroize(skip)]
    action: Operation,
    linked: bool,
    consent: bool,
    account: String,
    device: String,
    passphrase: String,
    #[serde(default)]
    contact: String,
    #[serde(default)]
    additional: Vec<String>,
    #[serde(default)]
    new_contact_ids: bool,
    // Mixed private requests bind one saved flag to each ID in batch order.
    saved_contact_flags: Option<Vec<bool>>,
    #[serde(default)]
    input: String,
    #[serde(default)]
    queue_after: Option<String>,
    #[serde(default)]
    delivery_revision: Option<String>,
    #[serde(default)]
    remove_position: Option<usize>,
    #[serde(default)]
    edit_position: Option<usize>,
    #[serde(default)]
    router: String,
    #[serde(default)]
    require_connected_pin: bool,
    #[serde(default)]
    reviewed_until: Option<u64>,
    #[serde(default)]
    missed_setup_until: Option<u64>,
    #[serde(default)]
    start_after_missed_setup: bool,
    #[serde(default)]
    #[zeroize(skip)]
    reviewed_retry: Option<RetryReview>,
    #[serde(default, deserialize_with = "explicit_signal")]
    #[zeroize(skip)]
    check_signal: Option<InboxSignal>,
    #[serde(default)]
    inbox_consent: bool,
    #[serde(default)]
    background_consent: bool,
    #[serde(default, deserialize_with = "explicit_contact_selection")]
    background_contacts: Option<Vec<String>>,
    #[serde(default, deserialize_with = "explicit_contact_selection")]
    find_contacts: Option<Vec<String>>,
    #[serde(default)]
    remember_router: bool,
    #[serde(default)]
    receive_after_renewal: bool,
    #[serde(default)]
    extended_sync: bool,
    #[serde(default)]
    wait_for_changes: bool,
    #[serde(default)]
    wait_for_text: bool,
    #[serde(default)]
    wait_for_setup: bool,
    #[serde(default)]
    wait_after_reply: bool,
    #[serde(default)]
    summary_only: bool,
    #[serde(default)]
    read_oldest_activity: bool,
    #[serde(default)]
    read_new_if_single: bool,
    #[serde(default)]
    read_linked_replies_if_single: bool,
    #[serde(default)]
    read_activity_if_single: bool,
    #[serde(default)]
    read_activity_for: Option<String>,
    #[serde(default)]
    history_consent: Option<bool>,
    #[serde(default)]
    #[zeroize(skip)]
    inbox_duration: Option<InboxDuration>,
}

fn invalid() -> DaemonError {
    DaemonError::InvalidInput("invalid device text exchange".into())
}

// Omission keeps the original operation. An explicit null must never
// turn an invalid selection into a review or check of the whole group.
fn explicit_contact_selection<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    Vec::<String>::deserialize(input).map(Some)
}

fn explicit_signal<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<InboxSignal>, D::Error> {
    InboxSignal::deserialize(input).map(Some)
}

fn inbox_offer(
    item: wbg_vault::vault::device_link::chat::InboxReview,
    contact: Option<&str>,
) -> Value {
    let mut offer = json!({
        "device":hex::encode(item.device), "own_device":item.own_device,
        "renewal":item.renewal, "duration":item.duration, "setup_until":item.setup_until
    });
    if item.start_after_missed_setup {
        offer["start_after_missed_setup"] = json!(true);
    }
    if item.previous_device_list {
        offer["previous_device_list"] = json!(true);
    }
    if let Some(id) = contact {
        offer["contact"] = json!(id);
    }
    offer
}

impl Request {
    fn read_choices(&self) -> usize {
        [
            self.read_oldest_activity,
            self.read_new_if_single,
            self.read_linked_replies_if_single,
            self.read_activity_if_single,
            self.read_activity_for.is_some(),
        ]
        .into_iter()
        .filter(|&chosen| chosen)
        .count()
    }

    fn parse(body: &[u8]) -> Result<Self> {
        if body.len() > 96 * 1024 {
            return Err(DaemonError::PayloadTooLarge);
        }
        serde_json::from_slice(body).map_err(|_| invalid())
    }

    fn inbox(&self) -> bool {
        matches!(
            self.action,
            Operation::RequestInbox
                | Operation::ReviewInbox
                | Operation::ReviewDeviceInbox
                | Operation::ReviewApprovalsInbox
                | Operation::ReviewChatApprovalsInbox
                | Operation::ReviewDestinationsInbox
                | Operation::StopDeliveryInbox
                | Operation::ApplyStopInbox
                | Operation::RenewInbox
                | Operation::SendRequestInbox
                | Operation::SendRenewalInbox
                | Operation::ApproveRenewalInbox
                | Operation::ForwardRequestInbox
                | Operation::ForwardRenewalInbox
                | Operation::AcceptRequestInbox
                | Operation::AcceptReceivedInbox
                | Operation::ReplaceInbox
                | Operation::DeliverInbox
                | Operation::FetchInbox
                | Operation::FinishInbox
                | Operation::CancelInbox
                | Operation::CheckInbox
                | Operation::ReceiveInbox
                | Operation::ForgetRouterInbox
                | Operation::RetrySetupInbox
                | Operation::RetryConfirmationInbox
                | Operation::RecoverInbox
                | Operation::ReplyInbox
                | Operation::StageInbox
                | Operation::QueueInbox
                | Operation::ReviewQueueInbox
                | Operation::StopSyncedRetryInbox
                | Operation::RemoveQueuedInbox
                | Operation::EditQueuedInbox
                | Operation::ApproveInbox
                | Operation::SendApprovalInbox
                | Operation::AcceptInbox
        )
    }

    fn history(&self) -> bool {
        matches!(
            self.action,
            Operation::ReviewHistory
                | Operation::ReviewDeviceHistory
                | Operation::ShareHistory
                | Operation::StopHistory
                | Operation::SyncHistory
                | Operation::ForgetRouterHistory
                | Operation::DisconnectHistory
        )
    }

    fn allowed_in(&self, mode: &str) -> bool {
        if self.require_connected_pin
            && (!matches!(mode, "desktop_account" | "phone_owner") || self.router.is_empty())
        {
            return false;
        }
        if self.background_consent && mode != "setup" {
            return false;
        }
        match self.action {
            Operation::SetPhoneOnly => return self.linked && mode == "linked",
            Operation::SetOffline => return self.linked && mode == "setup",
            _ => {}
        }
        let private = self.inbox() || self.history();
        match mode {
            "desktop_link" | "setup" => self.linked && private,
            "desktop_account" => !self.linked && private,
            "phone_owner" => {
                !self.linked
                    && match self.action {
                        Operation::ApproveInbox
                        | Operation::SendApprovalInbox
                        | Operation::AcceptInbox
                        | Operation::ReplaceInbox
                        | Operation::DeliverInbox => self.inbox_duration.is_some(),
                        // The vault verifies distinct signed request formats for
                        // one conversation and a batch of two to four new chats.
                        Operation::ShareHistory => self.history_consent == Some(true),
                        Operation::ReviewDeviceHistory => {
                            self.history_consent == Some(true)
                                && self.contact.is_empty()
                                && self.additional.is_empty()
                                && self.router.is_empty()
                        }
                        Operation::ReviewInbox
                        | Operation::ReviewDeviceInbox
                        | Operation::ReviewHistory
                        | Operation::StopHistory => self.additional.is_empty(),
                        Operation::ForwardRequestInbox
                        | Operation::ForwardRenewalInbox
                        | Operation::AcceptRequestInbox
                        | Operation::AcceptReceivedInbox => {
                            self.reviewed_until.is_some() && self.inbox_duration.is_some()
                        }
                        Operation::RetrySetupInbox | Operation::RetryConfirmationInbox => {
                            self.reviewed_retry.is_some()
                        }
                        Operation::ReviewApprovalsInbox
                        | Operation::ReviewDestinationsInbox
                        | Operation::StopDeliveryInbox => true,
                        Operation::ReviewChatApprovalsInbox => self.history_consent == Some(true),
                        _ => false,
                    }
            }
            "linked" => self.linked && !private,
            "account" => !self.linked && !private,
            _ => false,
        }
    }

    fn queue_action(&self) -> bool {
        matches!(
            self.action,
            Operation::StageInbox
                | Operation::QueueInbox
                | Operation::ReviewQueueInbox
                | Operation::StopSyncedRetryInbox
                | Operation::RemoveQueuedInbox
                | Operation::EditQueuedInbox
        )
    }

    fn local_queue(&self) -> Result<Action<'_>> {
        let op = match self.action {
            Operation::StageInbox => live::Operation::Stage(&self.input),
            Operation::QueueInbox => live::Operation::Queue(&self.input, self.queue_revision()?),
            Operation::ReviewQueueInbox => live::Operation::ReviewQueue,
            Operation::StopSyncedRetryInbox => {
                live::Operation::StopSyncedRetry(self.queue_revision()?)
            }
            Operation::RemoveQueuedInbox => live::Operation::RemoveQueued(
                self.remove_position.ok_or_else(invalid)?,
                self.queue_revision()?,
            ),
            Operation::EditQueuedInbox => live::Operation::EditQueued(
                self.edit_position.ok_or_else(invalid)?,
                self.queue_revision()?,
                &self.input,
            ),
            _ => return Err(invalid()),
        };
        Ok(Action::LocalQueue(
            self.reviewed_until.ok_or_else(invalid)?,
            op,
        ))
    }

    fn queue_revision(&self) -> Result<[u8; 32]> {
        let mut after = [0; 32];
        hex::decode_to_slice(self.queue_after.as_deref().ok_or_else(invalid)?, &mut after)
            .map_err(|_| invalid())?;
        Ok(after)
    }

    fn delivery_revision(&self) -> Result<[u8; 32]> {
        let mut revision = [0; 32];
        hex::decode_to_slice(
            self.delivery_revision.as_deref().ok_or_else(invalid)?,
            &mut revision,
        )
        .map_err(|_| invalid())?;
        Ok(revision)
    }

    fn validate_consent(&self) -> Result<()> {
        if let Some(ids) = &self.find_contacts {
            if self.action != Operation::ReviewApprovalsInbox
                || !(1..=4).contains(&ids.len())
                || !self.contact.is_empty()
                || !self.additional.is_empty()
            {
                return Err(invalid());
            }
            for (index, id) in ids.iter().enumerate() {
                let contact = AccountId::from_wbg0_string(id).map_err(|_| invalid())?;
                if contact.to_wbg0_string() != *id
                    || *id == self.account
                    || ids[..index].contains(id)
                {
                    return Err(invalid());
                }
            }
        }
        if let Some(saved) = &self.saved_contact_flags
            && (!self.linked
                || self.action != Operation::RequestInbox
                || self.new_contact_ids
                || saved.len() != 1 + self.additional.len()
                || !saved.contains(&true)
                || !saved.contains(&false))
        {
            return Err(invalid());
        }
        if self.new_contact_ids
            && (!self.linked
                || self.action != Operation::RequestInbox
                || self.additional.is_empty())
        {
            return Err(invalid());
        }
        if self.missed_setup_until.is_some()
            && (!matches!(
                self.action,
                Operation::SendRenewalInbox | Operation::RenewInbox
            ) || self.additional.is_empty()
                || self.reviewed_until.is_some()
                || self.queue_after.is_some()
                || self.inbox_duration.is_none())
        {
            return Err(invalid());
        }
        if self.start_after_missed_setup
            && (self.action != Operation::AcceptReceivedInbox || self.reviewed_until.is_none())
        {
            return Err(invalid());
        }
        if self.action == Operation::StopDeliveryInbox {
            self.delivery_revision()?;
        } else if self.delivery_revision.is_some() {
            return Err(invalid());
        }
        let queue_valid = match self.action {
            Operation::QueueInbox
            | Operation::StopSyncedRetryInbox
            | Operation::RemoveQueuedInbox
            | Operation::EditQueuedInbox => self.queue_revision().is_ok(),
            Operation::CheckInbox if self.queue_after.is_some() => {
                self.linked
                    && self.additional.is_empty()
                    && self.history_consent.is_none()
                    && !self.remember_router
                    && !self.summary_only
                    && self.read_choices() == 0
                    && self.queue_revision().is_ok()
            }
            Operation::RenewInbox | Operation::SendRenewalInbox => {
                self.queue_after.is_none()
                    || (self.additional.is_empty() && self.queue_revision().is_ok())
            }
            _ => self.queue_after.is_none(),
        };
        if !queue_valid
            || self.remove_position.is_some() != (self.action == Operation::RemoveQueuedInbox)
            || self.edit_position.is_some() != (self.action == Operation::EditQueuedInbox)
            || self
                .remove_position
                .or(self.edit_position)
                .is_some_and(|position| position > 7)
        {
            return Err(invalid());
        }
        let checking = matches!(
            self.action,
            Operation::SyncHistory | Operation::CheckInbox | Operation::ReceiveInbox
        );
        let single_check = self.linked && checking && self.additional.is_empty();
        let can_read = if self.read_oldest_activity {
            single_check
        } else {
            self.linked && ((checking && !self.additional.is_empty()) || self.receive_after_renewal)
        };
        // Extra time applies only to the separately authorized history pull.
        // The concurrent inbox listener keeps its own deadline and send mode.
        if (self.extended_sync && (!checking || self.history_consent != Some(true)))
            || (self.wait_for_text
                && (self.action != Operation::ReceiveInbox || self.background_consent))
            || (self.wait_for_setup
                && (self.action != Operation::ReceiveInbox
                    || self.wait_for_text
                    || self.history_consent.is_some()))
            || (self.wait_after_reply
                && self.action != Operation::ReplyInbox
                && !(self.action == Operation::CheckInbox && self.queue_after.is_some()))
            || (self.wait_for_changes && !self.extended_sync)
            || (self.summary_only && (!single_check || self.read_choices() != 0))
            || self.read_choices() > 1
            || (self.read_choices() == 1 && !can_read)
            || self.read_activity_for.as_ref().is_some_and(|id| {
                self.additional.is_empty() || (id != &self.contact && !self.additional.contains(id))
            })
        {
            return Err(invalid());
        }
        if self.receive_after_renewal
            && !matches!(self.action, Operation::FetchInbox | Operation::FinishInbox)
        {
            return Err(invalid());
        }
        if self.remember_router
            && !self.receive_after_renewal
            && !matches!(
                self.action,
                Operation::CheckInbox
                    | Operation::ReceiveInbox
                    | Operation::ReplyInbox
                    | Operation::SyncHistory
            )
        {
            return Err(invalid());
        }
        if let Some(review) = self.reviewed_retry
            && !matches!(
                (self.action, review.confirmation),
                (Operation::RetryConfirmationInbox, true) | (Operation::RetrySetupInbox, false)
            )
        {
            return Err(invalid());
        }
        if self.reviewed_until.is_some() {
            match self.action {
                _ if self.queue_action() && self.router.is_empty() => {}
                Operation::RequestInbox
                | Operation::SendRequestInbox
                | Operation::RenewInbox
                | Operation::SendRenewalInbox
                    if self.inbox_duration.is_some() && self.queue_after.is_none() => {}
                Operation::ForwardRequestInbox
                | Operation::ForwardRenewalInbox
                | Operation::SendApprovalInbox
                | Operation::AcceptRequestInbox
                | Operation::AcceptReceivedInbox => {}
                _ => return Err(invalid()),
            }
        }
        if self.background_consent
            && (!cfg!(feature = "android-inbox-lab")
                || !matches!(
                    self.action,
                    Operation::CheckInbox | Operation::ReceiveInbox | Operation::ReplyInbox
                )
                || self.wait_after_reply
                || self.history_consent.is_some())
        {
            return Err(invalid());
        }
        if !self.consent {
            return Err(DaemonError::ConsentRequired);
        }
        if matches!(self.action, Operation::RequestInbox | Operation::RenewInbox)
            && !self.additional.is_empty()
            && self.inbox_duration.is_none()
        {
            return Err(invalid());
        }
        if matches!(
            self.action,
            Operation::SendRequestInbox
                | Operation::SendRenewalInbox
                | Operation::SendApprovalInbox
                | Operation::ApproveRenewalInbox
                | Operation::ForwardRequestInbox
                | Operation::ForwardRenewalInbox
                | Operation::AcceptRequestInbox
                | Operation::AcceptReceivedInbox
        ) && self.inbox_duration.is_none()
        {
            return Err(invalid());
        }
        if self.inbox_duration.is_some()
            && !matches!(
                self.action,
                Operation::RequestInbox
                    | Operation::ApproveInbox
                    | Operation::SendApprovalInbox
                    | Operation::AcceptInbox
                    | Operation::RenewInbox
                    | Operation::SendRequestInbox
                    | Operation::SendRenewalInbox
                    | Operation::ApproveRenewalInbox
                    | Operation::ForwardRequestInbox
                    | Operation::ForwardRenewalInbox
                    | Operation::AcceptRequestInbox
                    | Operation::AcceptReceivedInbox
                    | Operation::ReplaceInbox
                    | Operation::DeliverInbox
            )
        {
            return Err(invalid());
        }
        if self.history() {
            let owner = matches!(
                self.action,
                Operation::ReviewHistory
                    | Operation::ReviewDeviceHistory
                    | Operation::ShareHistory
                    | Operation::StopHistory
            );
            let routed = matches!(
                self.action,
                Operation::ShareHistory | Operation::SyncHistory
            );
            if self.linked == owner
                || self.history_consent != Some(true)
                || self.inbox_consent
                || routed == self.router.is_empty()
                || self.router.len() > 128
            {
                return Err(invalid());
            }
        } else if self.history_consent.is_some()
            && !matches!(self.action, Operation::CheckInbox | Operation::ReceiveInbox)
            && !(self.action == Operation::ReviewChatApprovalsInbox
                && self.history_consent == Some(true))
        {
            return Err(invalid());
        } else if self.inbox() {
            let account_action = matches!(
                self.action,
                Operation::ApproveInbox
                    | Operation::SendApprovalInbox
                    | Operation::ReviewInbox
                    | Operation::ReviewDeviceInbox
                    | Operation::ReviewApprovalsInbox
                    | Operation::ReviewChatApprovalsInbox
                    | Operation::ReviewDestinationsInbox
                    | Operation::StopDeliveryInbox
                    | Operation::ApproveRenewalInbox
                    | Operation::ForwardRequestInbox
                    | Operation::ForwardRenewalInbox
                    | Operation::AcceptRequestInbox
                    | Operation::AcceptReceivedInbox
                    | Operation::AcceptInbox
                    | Operation::ReplaceInbox
                    | Operation::DeliverInbox
                    | Operation::RetrySetupInbox
                    | Operation::RetryConfirmationInbox
                    | Operation::RecoverInbox
            );
            if self.linked == account_action
                || !self.inbox_consent
                || self.router.is_empty()
                    != ((self.queue_action() && self.reviewed_until.is_some())
                        || matches!(
                            self.action,
                            Operation::ForgetRouterInbox
                                | Operation::ApplyStopInbox
                                | Operation::ReviewApprovalsInbox
                                | Operation::ReviewChatApprovalsInbox
                                | Operation::ReviewDestinationsInbox
                                | Operation::StopDeliveryInbox
                        ))
                || self.router.len() > 128
            {
                return Err(invalid());
            }
        } else if self.inbox_consent || !self.router.is_empty() {
            return Err(invalid());
        }
        Ok(())
    }

    fn validate(&self) -> Result<[u8; 32]> {
        self.validate_consent()?;
        if self.passphrase.is_empty() || self.passphrase.len() > 4096 {
            return Err(invalid());
        }
        let mut device = [0; 32];
        if self.check_signal.is_some() {
            if self.action != Operation::ReviewInbox || !self.additional.is_empty() {
                return Err(invalid());
            }
            hex::decode_to_slice(&self.device, &mut device).map_err(|_| invalid())?;
        } else if self.action == Operation::ReviewChatApprovalsInbox && !self.additional.is_empty()
        {
            // A group code is a local review for one specific enrolled device.
            hex::decode_to_slice(&self.device, &mut device).map_err(|_| invalid())?;
            if self.history_consent != Some(true) || hex::encode(device) != self.device {
                return Err(invalid());
            }
        } else if matches!(
            self.action,
            Operation::ReviewInbox
                | Operation::ReviewHistory
                | Operation::ReviewDestinationsInbox
                | Operation::ReviewChatApprovalsInbox
        ) {
            if !self.device.is_empty() {
                return Err(invalid());
            }
        } else {
            hex::decode_to_slice(&self.device, &mut device).map_err(|_| invalid())?;
        }
        AccountId::from_wbg0_string(&self.account).map_err(|_| invalid())?;
        if self.background_contacts.is_some() {
            self.background_batch()?;
        } else if !self.additional.is_empty() {
            self.batch_contacts()?;
        } else if matches!(
            self.action,
            Operation::ReviewDeviceInbox
                | Operation::ReviewApprovalsInbox
                | Operation::ReviewDeviceHistory
        ) {
            if !self.contact.is_empty() {
                return Err(invalid());
            }
        } else if matches!(self.action, Operation::SetOffline | Operation::SetPhoneOnly) {
            if !self.linked || !self.contact.is_empty() {
                return Err(invalid());
            }
        } else {
            self.contact_id()?;
        }
        match self.action {
            Operation::Request if !self.linked => return Err(invalid()),
            Operation::Approve | Operation::Accept | Operation::Revoke if self.linked => {
                return Err(invalid());
            }
            Operation::Send
            | Operation::ReplyInbox
            | Operation::StageInbox
            | Operation::QueueInbox
            | Operation::EditQueuedInbox
                if self.input.trim().is_empty() || self.input.len() > 2048 =>
            {
                return Err(invalid());
            }
            _ => {}
        }
        let needs_input = matches!(
            self.action,
            Operation::Approve
                | Operation::Accept
                | Operation::ApproveInbox
                | Operation::SendApprovalInbox
                | Operation::AcceptInbox
                | Operation::ReplaceInbox
                | Operation::DeliverInbox
                | Operation::FinishInbox
                | Operation::ApplyStopInbox
                | Operation::ShareHistory
                | Operation::Read
                | Operation::Revoke
                | Operation::Send
                | Operation::ReplyInbox
                | Operation::StageInbox
                | Operation::QueueInbox
                | Operation::EditQueuedInbox
        );
        if needs_input == self.input.is_empty() {
            return Err(invalid());
        }
        Ok(device)
    }

    fn contact_id(&self) -> Result<AccountId> {
        let contact = AccountId::from_wbg0_string(&self.contact).map_err(|_| invalid())?;
        if self.account == contact.to_wbg0_string() {
            return Err(invalid());
        }
        Ok(contact)
    }

    // Validate the full foreground group before narrowing it. Preserve its
    // order and reject duplicate, unknown or stale IDs before any exchange.
    fn background_batch(&self) -> Result<(Vec<AccountId>, Vec<AccountId>)> {
        let foreground = self.batch_contacts()?;
        let mut contacts = foreground.clone();
        if let Some(selected) = &self.background_contacts {
            if !self.background_consent
                || !matches!(self.action, Operation::CheckInbox | Operation::ReceiveInbox)
                || contacts.len() < 2
                || selected.is_empty()
                || selected.len() > contacts.len()
            {
                return Err(invalid());
            }
            contacts.retain(|id| selected.contains(&id.to_wbg0_string()));
            if contacts.len() != selected.len() {
                return Err(invalid());
            }
        }
        Ok((foreground, contacts))
    }

    // Only explicit group actions accept additional distinct contacts.
    fn batch_contacts(&self) -> Result<Vec<AccountId>> {
        let limit = match self.action {
            // A send can request background delivery only for its own chat.
            Operation::ReplyInbox => 1,
            Operation::CheckInbox
            | Operation::ReceiveInbox
            | Operation::ReviewInbox
            | Operation::ReviewChatApprovalsInbox
            | Operation::FetchInbox => 4,
            Operation::ShareHistory
            | Operation::SyncHistory
            | Operation::RequestInbox
            | Operation::RenewInbox
            | Operation::SendRequestInbox
            | Operation::SendRenewalInbox => {
                wbg_vault::vault::device_link::history::feed::MAX_SHARED_CHATS
            }
            _ => return Err(invalid()),
        };
        if self.additional.len() >= limit {
            return Err(invalid());
        }
        let mut contacts = vec![self.contact_id()?];
        for id in &self.additional {
            let contact = AccountId::from_wbg0_string(id).map_err(|_| invalid())?;
            if contact.to_wbg0_string() != *id || *id == self.account || contacts.contains(&contact)
            {
                return Err(invalid());
            }
            contacts.push(contact);
        }
        Ok(contacts)
    }

    fn review_destinations(
        &self,
        db: &VaultDb,
        identity: &wbg_crypto::IdentityKeyPair,
        now: u64,
    ) -> Result<Value> {
        let destinations = db
            .inbox_destinations(identity, self.contact_id()?, now)?
            .into_iter()
            .map(|item| {
                let mut row = json!({
                    "device": hex::encode(item.device), "expires_at": item.expires_at,
                    "queued": item.queued, "prepared": item.prepared,
                    "revision": hex::encode(item.revision)
                });
                if let Some(retry) = item.retry {
                    row["retry"] = json!(retry);
                }
                if item.share_replies {
                    row["share_replies"] = json!(true);
                    row["reply_peers"] = Value::Object(
                        item.reply_peers
                            .into_iter()
                            .map(|(device, comparison)| (hex::encode(device), json!(comparison)))
                            .collect(),
                    );
                }
                row
            })
            .collect::<Vec<_>>();
        Ok(json!({"destinations": destinations}))
    }

    // Only public IDs go into the search code. Never silently drop an
    // expired approval or turn this selection into an inbox setup code.
    fn approved_search(&self, db: &VaultDb, device: &[u8; 32], now: u64) -> Result<Value> {
        let ids = self.find_contacts.as_ref().ok_or_else(invalid)?;
        let review = db.owner_inbox_approvals(device, now)?;
        if review.paused
            || ids
                .iter()
                .any(|id| !review.approvals.iter().any(|row| row.contact == *id))
        {
            return Err(invalid());
        }
        let code = format!("WBG-FIND-CONTACTS-1:{}", ids.join(","));
        Ok(json!({"device":hex::encode(device), "contact_ids":ids,
            "search_qr":super::device_link::qr(&code)?}))
    }

    fn review_chat_approvals(&self, db: &VaultDb, device: &[u8; 32], now: u64) -> Result<Value> {
        let contact = self.contact_id()?;
        let approvals = if self.history_consent == Some(true) {
            db.owner_chat_access(contact, now)?
        } else {
            db.owner_chat_inbox_approvals(contact, now)?
        };
        let offer_contact = self.history_consent == Some(true)
            && approvals
                .iter()
                .any(|row| !row.paused && row.approval.is_none());
        let selected = approvals
            .into_iter()
            .filter(|row| self.additional.is_empty() || row.device == *device);
        let devices = selected.map(|row| {
            let mut item = json!({"device":hex::encode(row.device), "paused":row.paused, "approval":row.approval});
            if let Some(history) = row.history {
                item["history"] = json!(history);
            }
            item
        }).collect::<Vec<_>>();
        let mut review = json!({"contact":self.contact, "devices":devices});
        // A transcription aid only. Keep the device, owner and route out of the code.
        if !self.additional.is_empty() {
            let ids = self.batch_contacts()?;
            if self.history_consent != Some(true) || self.device != hex::encode(device) {
                return Err(invalid());
            }
            let access = db.owner_inbox_approvals(device, now)?;
            if access.paused {
                return Err(invalid());
            }
            let names = ids.iter().map(|id| id.to_wbg0_string()).collect::<Vec<_>>();
            // Report only the intersection, in the user's order. Never make a
            // QR for a different set of contacts without a fresh review.
            let approved = names
                .iter()
                .filter(|id| access.approvals.iter().any(|row| row.contact == **id))
                .collect::<Vec<_>>();
            if !approved.is_empty() {
                return Ok(json!({
                    "device":self.device, "contact":self.contact,
                    "contact_ids":names, "already_approved":approved
                }));
            }
            if !offer_contact {
                return Err(invalid());
            }
            let code = format!("WBG-INBOX-CONTACTS-1:{}", names.join(","));
            review["contact_qr"] = json!(super::device_link::qr(&code)?);
            review["contact_ids"] = json!(names);
            review["device"] = json!(self.device);
        } else if offer_contact {
            let code = format!("WBG-INBOX-CONTACT-1:{}", contact.to_wbg0_string());
            review["contact_qr"] = json!(super::device_link::qr(&code)?);
        }
        Ok(review)
    }

    fn review_signal(
        &self,
        db: &VaultDb,
        identity: &wbg_crypto::IdentityKeyPair,
        pin: [u8; 32],
        now: u64,
    ) -> Result<Value> {
        let signal = self.check_signal.ok_or_else(invalid)?;
        // The account handler consumed the passphrase before opening the vault.
        let mut device = [0; 32];
        hex::decode_to_slice(&self.device, &mut device).map_err(|_| invalid())?;
        let contact = self.contact_id()?;
        let status = db.review_inbox_signal(identity, contact, device, pin, signal, now)?;
        Ok(match status {
            Some(SignalStatus::Waiting { until }) => json!({"waiting_until":until}),
            Some(SignalStatus::Retry(item)) => json!({"retries":[{
                "contact":contact.to_wbg0_string(), "device":hex::encode(item.device),
                "expires_at":item.expires_at, "review":item.review
            }]}),
            None => json!({"retries":[]}),
        })
    }

    fn review_retries(
        db: &VaultDb,
        identity: &wbg_crypto::IdentityKeyPair,
        contact: AccountId,
        pin: [u8; 32],
        now: u64,
    ) -> Result<Vec<Value>> {
        Ok(db
            .review_inbox_retries(identity, contact, pin, now)?
            .into_iter()
            .map(|item| {
                json!({
                    "contact":contact.to_wbg0_string(), "device":hex::encode(item.device),
                    "expires_at":item.expires_at, "review":item.review
                })
            })
            .collect())
    }

    #[cfg(target_os = "linux")]
    fn review_inboxes(
        &self,
        db: &VaultDb,
        identity: &wbg_crypto::IdentityKeyPair,
        route: wbg_vault::vault::device_link::history::feed::Route,
        now: u64,
    ) -> Result<Value> {
        if self.check_signal.is_some() {
            return self.review_signal(db, identity, route.relay, now);
        }
        let mut offers = Vec::new();
        let mut retries = Vec::new();
        for contact in self.batch_contacts()? {
            let reviews = db.review_inbox_requests(identity, contact, route, now, &Envelopes)?;
            let id = (!self.additional.is_empty()).then(|| contact.to_wbg0_string());
            offers.extend(
                reviews
                    .into_iter()
                    .map(|item| inbox_offer(item, id.as_deref())),
            );
            retries.extend(Self::review_retries(
                db,
                identity,
                contact,
                route.relay,
                now,
            )?);
        }
        let mut result = json!({"offers":offers});
        if !retries.is_empty() {
            result["retries"] = json!(retries);
        }
        Ok(result)
    }

    fn change_inbox(&self, db: &VaultDb, contact: AccountId, pin: [u8; 32]) -> Result<Value> {
        let duration = self.inbox_duration.unwrap_or_default();
        let packet;
        let action = match self.action {
            Operation::RequestInbox | Operation::SendRequestInbox => match self.reviewed_until {
                Some(until) => Action::RetryRequestInbox(pin, duration, until),
                None => Action::RequestInbox(pin, duration),
            },
            Operation::RenewInbox | Operation::SendRenewalInbox => {
                if let Some(until) = self.reviewed_until {
                    Action::RetryRenewalInbox(pin, duration, until)
                } else if self.queue_after.is_some() {
                    Action::RenewQueuedInbox(pin, duration, self.queue_revision()?)
                } else {
                    Action::RenewInbox(pin, duration)
                }
            }
            Operation::FinishInbox => {
                packet = device_chat::from_code(&self.input)?;
                Action::FinishInbox(packet.as_wire_bytes(), pin)
            }
            Operation::CancelInbox => Action::CancelInbox(pin),
            _ => return Err(invalid()),
        };
        let now = unix_ms() / 1000;
        let mut result =
            response(db.device_text(Endpoint::Linked, contact, action, now, &Envelopes)?)?;
        if matches!(
            self.action,
            Operation::RenewInbox | Operation::SendRenewalInbox
        ) && let Some(renewal) = db
            .pending_inbox_renewals(now)?
            .into_iter()
            .find(|row| row.contact == self.contact)
        {
            // A retry keeps the original approval window. Only show the
            // existing sealed request, never the renewal metadata, in QR.
            if renewal.setup.as_ref().is_some_and(|setup| {
                !setup.needs_reapproval && u64::try_from(setup.approve_by).is_ok_and(|by| by > now)
            }) {
                attach_request_qrs(&mut result);
            }
            result["renewal"] = json!(renewal);
        }
        Ok(result)
    }

    fn exchange(
        &self,
        db: &VaultDb,
        identity: Option<&wbg_crypto::IdentityKeyPair>,
        device: [u8; 32],
    ) -> Result<Value> {
        let render = |outcome| -> Result<Value> {
            let mut result = response(outcome)?;
            let kind = match self.action {
                Operation::Request => "REQUEST",
                Operation::Approve => "APPROVAL",
                Operation::Send | Operation::Retry => "TEXT",
                _ => return Ok(result),
            };
            if let Some(code) = result["code"].as_str()
                && let Some(frames) = super::device_link::offline_qrs(code, kind)
            {
                result["offline_qrs"] = json!(frames);
            }
            Ok(result)
        };
        let contact = self.contact_id()?;
        let packet;
        let action = match self.action {
            Operation::Request => Action::Request,
            Operation::Send => Action::Send(&self.input),
            Operation::Show => Action::Show,
            Operation::Retry => Action::Retry,
            Operation::Accept | Operation::Read | Operation::Approve => {
                packet = device_chat::from_code(&self.input)?;
                let wire = packet.as_wire_bytes();
                match self.action {
                    Operation::Approve => {
                        return render(device_chat::account_action(
                            db,
                            identity.ok_or_else(invalid)?,
                            contact,
                            Command::Approve(device, wire),
                        )?);
                    }
                    Operation::Accept => Action::Accept(wire),
                    _ => Action::Read(wire),
                }
            }
            Operation::Revoke => {
                return response(device_chat::account_action(
                    db,
                    identity.ok_or_else(invalid)?,
                    contact,
                    Command::Revoke(device, &self.input),
                )?);
            }
            Operation::SetOffline
            | Operation::SetPhoneOnly
            | Operation::ReviewHistory
            | Operation::ReviewDeviceHistory
            | Operation::ShareHistory
            | Operation::StopHistory
            | Operation::SyncHistory
            | Operation::ForgetRouterHistory
            | Operation::DisconnectHistory
            | Operation::ReviewInbox
            | Operation::ReviewDeviceInbox
            | Operation::ReviewApprovalsInbox
            | Operation::ReviewChatApprovalsInbox
            | Operation::ReviewDestinationsInbox
            | Operation::StopDeliveryInbox
            | Operation::ApplyStopInbox
            | Operation::RenewInbox
            | Operation::SendRequestInbox
            | Operation::SendRenewalInbox
            | Operation::ApproveRenewalInbox
            | Operation::ForwardRequestInbox
            | Operation::ForwardRenewalInbox
            | Operation::AcceptRequestInbox
            | Operation::AcceptReceivedInbox
            | Operation::ReplaceInbox
            | Operation::DeliverInbox
            | Operation::FetchInbox
            | Operation::FinishInbox
            | Operation::CancelInbox
            | Operation::ApproveInbox
            | Operation::SendApprovalInbox
            | Operation::AcceptInbox
            | Operation::RequestInbox
            | Operation::CheckInbox
            | Operation::ReceiveInbox
            | Operation::ForgetRouterInbox
            | Operation::RetrySetupInbox
            | Operation::RetryConfirmationInbox
            | Operation::RecoverInbox
            | Operation::ReplyInbox
            | Operation::StageInbox
            | Operation::QueueInbox
            | Operation::ReviewQueueInbox
            | Operation::StopSyncedRetryInbox
            | Operation::EditQueuedInbox
            | Operation::RemoveQueuedInbox => return Err(invalid()),
        };
        match identity {
            None if self.linked => render(db.device_text(
                Endpoint::Linked,
                contact,
                action,
                unix_ms() / 1000,
                &Envelopes,
            )?),
            Some(peer) if !self.linked => render(device_chat::account_action(
                db,
                peer,
                contact,
                Command::Peer(device, action),
            )?),
            _ => Err(invalid()),
        }
    }
}

fn response(outcome: Outcome) -> Result<Value> {
    Ok(match outcome {
        Outcome::Live(_) | Outcome::SavedHistory => return Err(invalid()),
        Outcome::Accepted => json!({"accepted":true}),
        Outcome::Revoked => json!({"revoked":true}),
        Outcome::Sealed(bytes) => {
            let packet = SealedEnvelope::from_wire_bytes(bytes).map_err(|_| invalid())?;
            json!({"code":device_chat::to_code(&packet)?})
        }
        Outcome::Messages(messages) => {
            json!({"messages":messages.iter().map(|m|json!({"outgoing":m.outgoing,"body":m.body})).collect::<Vec<_>>()})
        }
    })
}

fn inbox_approval_response(outcome: Outcome) -> Result<Value> {
    let mut result = response(outcome)?;
    if let Some(code) = result["code"].as_str()
        && let Some(frames) = super::device_link::inbox_approval_qrs(code)
    {
        result["inbox_approval_qrs"] = json!(frames);
    }
    Ok(result)
}

fn inbox_acceptance_response(outcome: Outcome) -> Result<Value> {
    let mut result = response(outcome)?;
    // Initial acceptance has no confirmation code. Only a contact that
    // accepted a renewal can offer this private fallback to the linked app.
    if let Some(code) = result["code"].as_str()
        && let Some(frames) = super::device_link::inbox_confirmation_qrs(code)
    {
        result["inbox_confirmation_qrs"] = json!(frames);
    }
    Ok(result)
}

// Acceptance is already committed. If a receipt races this read or the
// local review fails, keep the successful result and any private code.
fn inbox_delivery_response(
    outcome: Outcome,
    db: &VaultDb,
    identity: &wbg_crypto::IdentityKeyPair,
    contact: AccountId,
    device: [u8; 32],
    pin: [u8; 32],
    now: u64,
) -> Result<Value> {
    let signal = if matches!(outcome, Outcome::Accepted) {
        InboxSignal::Setup
    } else {
        InboxSignal::Confirmation
    };
    let mut result = inbox_acceptance_response(outcome)?;
    if let Ok(Some(SignalStatus::Waiting { until })) =
        db.review_inbox_signal(identity, contact, device, pin, signal, now)
    {
        result["waiting_until"] = json!(until);
    }
    Ok(result)
}

// Stopping delivery has already committed. A missing notice or QR must
// never cause the contact to retry the withdrawal.
fn stopped_inbox_response(notice: Option<Vec<u8>>) -> Value {
    let mut result = notice
        .and_then(|wire| response(Outcome::Sealed(wire)).ok())
        .unwrap_or_else(|| json!({}));
    result["delivery_stopped"] = json!(true);
    if let Some(code) = result["code"].as_str()
        && let Some(frames) = super::device_link::inbox_stop_qrs(code)
    {
        result["inbox_stop_qrs"] = json!(frames);
    }
    result
}

fn open_link(root: &Path, request: &Request, key: [u8; 32]) -> Result<VaultDb> {
    let dir = root.join("device-link");
    if !request.linked || !std::fs::symlink_metadata(&dir).is_ok_and(|meta| meta.is_dir()) {
        return Err(invalid());
    }
    let db = VaultDb::open_existing(&dir, request.passphrase.as_bytes())?;
    let LinkState::Linked { device, account } = db.device_link_state(unix_ms() / 1000)? else {
        return Err(invalid());
    };
    if device != key || account.to_wbg0_string() != request.account {
        return Err(invalid());
    }
    Ok(db)
}

fn linked_action(root: &Path, request: &Request, key: [u8; 32], offline: bool) -> Result<Value> {
    let db = open_link(root, request, key)?;
    if matches!(
        request.action,
        Operation::SetOffline | Operation::SetPhoneOnly
    ) {
        if !request.allowed_in(if offline { "linked" } else { "setup" }) {
            return Err(invalid());
        }
        network::save_link_mode(root, request.action == Operation::SetOffline)?;
        return Ok(json!({"restart":true}));
    }
    if !offline {
        return Err(invalid());
    }
    request.exchange(&db, None, key)
}

fn checked_chat(db: &VaultDb, request: &Request, mut view: Value) -> Result<Value> {
    if request.summary_only || request.read_oldest_activity {
        // Never fall back to the latest page. Opening it consumes reminders.
        if request.summary_only {
            view["summary_only"] = json!(true);
        }
        return selected_summary(db, request, view);
    }
    saved_chat(db, request.contact_id()?, view)
}

fn saved_chat(db: &VaultDb, contact: AccountId, mut view: Value) -> Result<Value> {
    let id = contact.to_wbg0_string();
    // A signed page can change the name even without new messages. Return
    // only the selected local entry, including a newly created inbox copy.
    let saved = db.linked_contacts()?.into_iter().find(|c| c.contact == id);
    let mut messages = Vec::new();
    if saved.is_some() {
        let page = db.open_saved_page(Some(&id), Some(0))?;
        if !page.new_positions.is_empty() {
            view["new_positions"] = json!(page.new_positions);
        }
        if !page.other_device_positions.is_empty() {
            view["other_device_positions"] = json!(page.other_device_positions);
        }
        let history = page.history;
        super::device_link::reply_reminders(db, &mut view, std::iter::once(id.as_str()));
        if let Ok(counts) = db.linked_unopened_counts() {
            view["unopened"] = json!(counts.get(&id).copied().unwrap_or_default());
        }
        if history.older {
            view["older"] = json!(true);
        }
        for m in &history.messages {
            messages.push(json!({"outgoing":m.outgoing,"body":m.body}));
        }
    }
    view["contacts"] = json!(saved.as_slice());
    view["messages"] = Value::Array(messages);
    Ok(view)
}

fn inbox_summary(check: &crate::device_live::CheckResult) -> Value {
    use crate::device_live::ReplyState;
    let mut view = json!({"received":check.received,"delivered":check.delivered,
        "pending":matches!(check.reply, ReplyState::Pending | ReplyState::QueuedOffline),
        "can_reply":check.reply == ReplyState::Ready, "established":check.established,
        "expires_at":check.expires_at, "renewing":check.reply == ReplyState::Renewing});
    if check.confirmed_replies != 0 {
        view["confirmed_replies"] = json!(check.confirmed_replies);
    }
    if view["pending"] == true {
        view["reply_count"] = json!(check.reply_count);
        view["first_unsent"] = json!(check.first_unsent);
    }
    if check.reply == ReplyState::QueuedOffline {
        view["queued_offline"] = json!(true);
    }
    if check.share_replies {
        view["share_replies"] = json!(true);
    }
    if check.needs_reapproval {
        view["needs_reapproval"] = json!(true);
        view["can_reply"] = json!(false);
    }
    if check.linked_replies > 0 {
        view["linked_replies"] = json!(check.linked_replies);
    }
    if check.wait_interrupted {
        view["wait_interrupted"] = json!(true);
    }
    view
}

fn combined_summary(
    check: Result<crate::device_live::CheckResult>,
    progress: Result<crate::device_feed::Progress>,
) -> Result<Value> {
    use crate::device_feed::Progress;
    // Inbox and history have separate grants. Only a verified page can
    // justify showing progress after the inbox failed. Never infer a receipt.
    let sync = progress.unwrap_or(Progress::Waiting);
    if sync == Progress::Revoked {
        return Err(DaemonError::VaultLocked);
    }
    let mut view = match check {
        Ok(check) => inbox_summary(&check),
        Err(DaemonError::VaultLocked) => return Err(DaemonError::VaultLocked),
        Err(_) if matches!(sync, Progress::More | Progress::Current) => json!({"failed": true}),
        Err(error) => return Err(error),
    };
    view["sync"] = json!(sync);
    Ok(view)
}

fn selected_contacts(db: &VaultDb, request: &Request) -> Result<Value> {
    let contacts = db.linked_contacts()?;
    let counts = db.linked_unopened_counts().ok();
    let selected: Vec<_> = contacts
        .iter()
        .filter(|entry| {
            entry.contact == request.contact || request.additional.contains(&entry.contact)
        })
        .map(|entry| {
            let mut local = json!(entry);
            if let Some(counts) = &counts {
                local["unopened"] = json!(counts.get(&entry.contact).copied().unwrap_or_default());
            }
            local
        })
        .collect();
    Ok(json!(selected))
}

fn selected_summary(db: &VaultDb, request: &Request, mut view: Value) -> Result<Value> {
    view["contacts"] = selected_contacts(db, request)?;
    open_selected_page(db, request, &mut view)?;
    selected_reply_reminders(db, request, &mut view);
    Ok(view)
}

fn selected_reply_reminders(db: &VaultDb, request: &Request, view: &mut Value) {
    super::device_link::reply_reminders(
        db,
        view,
        std::iter::once(request.contact.as_str())
            .chain(request.additional.iter().map(String::as_str)),
    );
}

fn renewal_summary(db: &VaultDb, request: &Request, mut view: Value) -> Value {
    // Receiving and opening a saved page are separate choices. An unavailable
    // local reader must not hide an already committed confirmation.
    if request.receive_after_renewal {
        if let Ok(entries) = selected_contacts(db, request) {
            view["contacts"] = entries;
            if open_selected_page(db, request, &mut view).is_err() {
                view["read_unavailable"] = json!(true);
            }
            selected_reply_reminders(db, request, &mut view);
        } else if request.read_choices() == 1 {
            view["read_unavailable"] = json!(true);
        }
    }
    view
}

fn open_selected_page(db: &VaultDb, request: &Request, view: &mut Value) -> Result<()> {
    if request.read_choices() != 1 {
        return Ok(());
    }
    let replies = request.read_linked_replies_if_single;
    let chosen = request.read_activity_for.as_deref();
    let activity =
        request.read_activity_if_single || request.read_oldest_activity || chosen.is_some();
    let counts = if replies || activity {
        let Ok(counts) = db.linked_unseen_reply_counts() else {
            view["read_unavailable"] = json!(true);
            return Ok(());
        };
        Some(counts)
    } else {
        None
    };
    let selected: Vec<_> = std::iter::once(request.contact.as_str())
        .chain(request.additional.iter().map(String::as_str))
        .collect();
    // Keep the full selection for renewal receipts. Only the explicitly
    // named chat may contribute a page when several chats have reminders.
    let read_scope = match &chosen {
        Some(id) if selected.contains(id) => std::slice::from_ref(id),
        Some(_) => return Err(invalid()),
        None => selected.as_slice(),
    };
    let contacts = view["contacts"].as_array().ok_or_else(invalid)?;
    if activity && contacts.iter().any(|entry| !entry["unopened"].is_u64()) {
        view["read_unavailable"] = json!(true);
        return Ok(());
    }
    let mut unread = contacts.iter().enumerate().filter(|(_, entry)| {
        if chosen.is_some_and(|id| entry["contact"] != id) {
            return false;
        }
        (!replies && entry["unopened"].as_u64().is_some_and(|n| n > 0))
            || counts.as_ref().is_some_and(|counts| {
                entry["contact"]
                    .as_str()
                    .is_some_and(|id| counts.contains_key(id))
            })
    });
    let Some((index, entry)) = unread.next() else {
        return Ok(());
    };
    if unread.next().is_some() {
        return Ok(());
    }
    // Recheck the read scope in the vault transaction. A stale count
    // must never open a different chat or discard successful deliveries.
    let id = entry["contact"].as_str().ok_or_else(invalid)?;
    if request.receive_after_renewal {
        // Only a successful receive can open a chat after renewal.
        let result = if request.additional.is_empty() && id == request.contact {
            &*view
        } else {
            let position = selected.iter().position(|&s| s == id).ok_or_else(invalid)?;
            let row = &view["confirmations"][position];
            if row["contact"] != id {
                return Err(invalid());
            }
            row
        };
        if result["accepted"] != true
            || result["received"].as_u64().is_none()
            || result["receive_failed"] == true
            || result["failed"] == true
        {
            return Ok(());
        }
    }
    let opened = if activity {
        db.open_only_activity_in(id, read_scope)
    } else if request.receive_after_renewal && request.additional.is_empty() {
        if replies {
            db.open_linked_reply_page(&request.contact)
        } else {
            db.open_saved_page(Some(&request.contact), None)
        }
    } else if replies {
        db.open_only_linked_reply_in(id, &selected)
    } else {
        db.open_only_unread_in(id, &selected)
    };
    if let Ok(page) = opened {
        let messages: Vec<_> = page
            .history
            .messages
            .iter()
            .map(|m| json!({"outgoing":m.outgoing,"body":m.body}))
            .collect();
        let remaining = entry["unopened"]
            .as_u64()
            .unwrap_or_default()
            .saturating_sub(page.new_positions.len() as u64);
        view["contacts"][index]["unopened"] = json!(remaining);
        // The displayed chat can be any member of a group. Keep its own
        // paging position so the reader can continue without reopening it.
        view["opened"] = json!({"contact":page.history.contact, "messages":messages,
            "new_positions":page.new_positions, "offset":page.offset, "older":page.history.older});
        if replies || (activity && page.first_linked_reply.is_some()) {
            view["opened"]["linked_reply_position"] = json!(page.first_linked_reply);
        }
        if !page.other_device_positions.is_empty() {
            view["opened"]["other_device_positions"] = json!(page.other_device_positions);
        }
    } else {
        view["read_unavailable"] = json!(true);
    }
    Ok(())
}

fn queue_details(view: &mut Value, update: &wbg_vault::vault::device_link::chat::live::Update) {
    view["reply_count"] = json!(update.reply_count);
    view["established"] = json!(update.remote.is_some());
    if update.share_replies {
        view["share_replies"] = json!(true);
    }
    if update.needs_reapproval {
        view["needs_reapproval"] = json!(true);
        view["can_reply"] = json!(false);
    }
    if update.first_unsent {
        view["first_unsent"] = json!(true);
    }
    if let Some(revision) = update.queue_after {
        view["queue_after"] = json!(hex::encode(revision));
    }
}

// Keep the encrypted text code usable even when it does not fit in QR frames.
fn attach_request_qrs(result: &mut Value) {
    if let Some(code) = result["code"].as_str()
        && let Some(rows) = super::device_link::inbox_request_qrs(code)
    {
        result["inbox_request_qrs"] = json!(rows);
    }
}

// A retry can reuse an earlier deadline. Read the committed window rather
// than computing a new one from the requested duration. Missing optional
// metadata must not turn a completed change into an apparent failure.
fn with_inbox_window(db: &VaultDb, contact: AccountId, mut result: Value) -> Value {
    if let Ok(inbox) = db.saved_inbox(&contact.to_wbg0_string(), unix_ms() / 1000) {
        result["inbox"] = json!(inbox);
    }
    result
}

fn pause_sharing(view: &mut Value) {
    if view["share_replies"] == true {
        view["needs_reapproval"] = json!(true);
        view["can_reply"] = json!(false);
    }
}

async fn linked_inbox(root: &Path, db: &VaultDb, request: Request, mode: &str) -> Result<Value> {
    let before = (request.history_consent == Some(true)
        || request.action == Operation::SyncHistory)
        .then(|| db.linked_device_list_version())
        .transpose()?;
    let had_update = before.is_some() && db.pending_linked_update(unix_ms() / 1000).is_ok();
    let mut result = run_linked_inbox(root, db, request, mode).await?;
    // Signal only the loss of a previously usable request. Never return
    // the private transfer code or contact during an inbox check.
    if had_update
        && matches!(
            db.pending_linked_update(unix_ms() / 1000),
            Err(wbg_vault::VaultError::InvalidInput(_))
        )
    {
        result["pending_update_ended"] = json!(true);
    }
    // A concurrent history check may have committed a newer list after
    // the inbox check returned. Invalidate permission even in other chats
    // without returning their identities in this response.
    if let Some(before) = before
        && db
            .linked_device_list_version()
            .is_ok_and(|now| now != before)
    {
        result["device_list_changed"] = json!(true);
        for check in result
            .get_mut("checks")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            pause_sharing(check);
        }
        pause_sharing(&mut result);
    }
    Ok(result)
}

fn queue_view(action: Operation, update: &live::Update) -> Value {
    let mut view = json!({"pending":update.reply_count != 0, "delivered":false,
        "can_reply":update.reply_count == 0 && update.remote.is_some(), "expires_at":update.expires_at});
    queue_details(&mut view, update);
    if let Some(replies) = &update.reviewed_replies {
        view["reviewed_replies"] = json!(replies.as_slice());
        if update.synced_retry {
            view["synced_retry"] = json!(true);
        }
        if action == Operation::StopSyncedRetryInbox {
            view["retry_stopped"] = json!(true);
        }
        view["removed"] = json!(action == Operation::RemoveQueuedInbox);
        if action == Operation::EditQueuedInbox {
            view["edited"] = json!(true);
        }
        return view;
    }
    view["queued_locally"] = json!(true);
    view["messages"] = json!([]);
    view
}

// Local queue changes replace the UI's grant record without returning
// delivery receipts. Recheck the pin even after removing the last draft.
#[cfg(feature = "android-inbox-lab")]
fn match_queue_lab_pin(db: &VaultDb, contact: &str, pin: [u8; 32], view: &mut Value) {
    if view["established"] == true
        && view["needs_reapproval"] != true
        && let Ok(Some(until)) = db.pinned_inbox_until(contact, pin, unix_ms() / 1000)
        && view["expires_at"] == until
    {
        view["lab_inbox_until"] = json!(until);
    }
}

/// Under the same private resume lease, use the ordinary local review.
/// A missing or changed queue leaves the directory available for selection.
pub(super) fn resume_queue(
    db: &VaultDb,
    pending: &wbg_vault::vault::device_link::chat::inbox::PendingReplies,
    at: u64,
) -> Option<Value> {
    let contact = AccountId::from_wbg0_string(&pending.contact).ok()?;
    let until = u64::try_from(pending.expires_at).ok()?;
    let Outcome::Live(update) = db
        .device_text(
            Endpoint::Linked,
            contact,
            Action::LocalQueue(until, live::Operation::ReviewQueue),
            at,
            &Envelopes,
        )
        .ok()?
    else {
        return None;
    };
    if update.reviewed_replies.as_ref()?.len() != pending.reply_count
        || update.first_unsent != pending.first_unsent
        || update.queue_after.is_none()
    {
        return None;
    }
    let mut view = queue_view(Operation::ReviewQueueInbox, &update);
    view["contact"] = json!(pending.contact);
    Some(view)
}

async fn run_linked_inbox(
    root: &Path,
    db: &VaultDb,
    mut request: Request,
    mode: &str,
) -> Result<Value> {
    let contact = request.contact_id()?;
    if request.action == Operation::ApplyStopInbox {
        let packet = device_chat::from_code(&request.input)?;
        let expires_at = db.apply_inbox_stop(
            contact,
            packet.as_wire_bytes(),
            unix_ms() / 1000,
            &Envelopes,
        )?;
        return Ok(json!({"inbox_stopped":true,"expires_at":expires_at}));
    }
    if request.action == Operation::ForgetRouterInbox {
        db.forget_inbox_router(&contact.to_wbg0_string())?;
        return Ok(json!({"router_forgotten":true}));
    }
    if request.action == Operation::DisconnectHistory {
        db.disconnect_history(&contact.to_wbg0_string())?;
        return Ok(json!({"disconnected":true}));
    }
    if request.action == Operation::ForgetRouterHistory {
        db.forget_history_router(&contact.to_wbg0_string())?;
        return Ok(json!({"history_router_forgotten":true}));
    }
    let policy: fn(&Path, &str) -> Result<wbg_overlay::RouteHop> = match mode {
        "setup" => network::phone_inbox_router,
        #[cfg(target_os = "linux")]
        "desktop_link" => network::device_relay,
        _ => return Err(invalid()),
    };
    let local_view = |update: &live::Update| {
        let view = queue_view(request.action, update);
        #[cfg(feature = "android-inbox-lab")]
        if mode == "setup"
            && let Ok(router) = network::linked_mail_router(root)
            && (request.router.is_empty() || request.router == router.to_peer_spec())
        {
            let mut view = view;
            match_queue_lab_pin(db, &request.contact, router.hop_pk, &mut view);
            return view;
        }
        view
    };
    if request.queue_action() && request.router.is_empty() {
        let outcome = db.device_text(
            Endpoint::Linked,
            contact,
            request.local_queue()?,
            unix_ms() / 1000,
            &Envelopes,
        )?;
        let Outcome::Live(update) = outcome else {
            return Err(invalid());
        };
        let mut view = local_view(&update);
        // A local review replaces the client's grant record. Reprove
        // the saved history pin for this contact without opening a
        // connection. A missing hint must not fail a committed edit.
        if update.reply_count != 0
            && update.reviewed_replies.is_some()
            && let Ok(routes) = db.history_routers()
            && let Some(hint) = routes.iter().find(|hint| hint.contact == request.contact)
            && let Ok(Some(until)) = db.saved_history_inbox_until(
                &hint.contact,
                hint.address,
                hint.relay,
                unix_ms() / 1000,
            )
            && until == update.expires_at
        {
            let spec =
                wbg_overlay::RouteHop::new(hint.address.to_string(), hint.relay).to_peer_spec();
            if policy(root, &spec).is_ok() {
                view["matching_history_router"] = json!(spec);
                view["inbox_until"] = json!(until);
            }
        }
        return Ok(view);
    }
    let router = policy(root, &request.router)?;
    let session = |id| crate::device_live::ForegroundInbox::new(root, db, id, router.clone());
    // Recheck the saved address and pin locally whenever the UI replaces
    // its inbox entry. A missing hint must never hide a committed change.
    let match_inbox = |id: &str, view: &mut Value| {
        if let Ok(address) = router.addr.parse()
            && let Ok(Some(until)) =
                db.saved_history_inbox_until(id, address, router.hop_pk, unix_ms() / 1000)
        {
            view["inbox_until"] = json!(until);
        }
    };
    if request.queue_action() {
        let inbox = session(contact);
        let update = match request.action {
            Operation::StageInbox => inbox.stage(&request.input)?,
            Operation::ReviewQueueInbox => inbox.review_queue(None)?,
            Operation::StopSyncedRetryInbox => {
                inbox.stop_synced_retry(request.queue_revision()?)?
            }
            Operation::EditQueuedInbox => inbox.edit_queued(
                request.edit_position.ok_or_else(invalid)?,
                request.queue_revision()?,
                &request.input,
            )?,
            Operation::RemoveQueuedInbox => inbox.review_queue(Some((
                request.remove_position.ok_or_else(invalid)?,
                request.queue_revision()?,
            )))?,
            _ => inbox.queue(&request.input, request.queue_revision()?)?,
        };
        let mut view = local_view(&update);
        match_inbox(&contact.to_wbg0_string(), &mut view);
        // Only an append from the connected chat requests past messages.
        if request.action == Operation::QueueInbox {
            return saved_chat(db, contact, view);
        }
        return Ok(view);
    }
    let history = async |id: &str| {
        use crate::device_feed::ForegroundMode;
        let mode = if request.wait_for_changes {
            ForegroundMode::WaitForChanges
        } else if request.extended_sync {
            ForegroundMode::CatchUp
        } else {
            ForegroundMode::Quick
        };
        crate::device_feed::foreground(root, db, router.clone(), id, mode, policy).await
    };
    let history_view = |id: &str, progress: crate::device_feed::Progress| {
        use crate::device_feed::Progress;
        let mut view = json!({"sync":progress});
        // Only a verified page can establish this shortcut. A combined inbox
        // check has separate consent and must never save a history address.
        if request.remember_router && matches!(progress, Progress::Current | Progress::More) {
            let saved = router.addr.parse().is_ok_and(|address| {
                db.remember_history_router(id, address, router.hop_pk)
                    .is_ok()
            });
            view["history_router_saved"] = json!(saved);
            if saved {
                match_inbox(id, &mut view);
            }
        }
        view
    };
    let send_proposal = |id, kind, retry: Option<RetriedInbox>| {
        let relay = router.clone();
        async move {
            let transfer = async move {
                if let Some(retry) = retry {
                    crate::device_feed::send_sealed_proposal(
                        root,
                        db,
                        relay,
                        retry.owner,
                        retry.payload,
                        policy,
                    )
                    .await
                } else {
                    crate::device_feed::send_inbox_proposal(root, db, relay, id, kind, policy).await
                }
            };
            matches!(
                tokio::time::timeout(std::time::Duration::from_secs(7), transfer).await,
                Ok(Ok(()))
            )
        }
    };
    let refresh_routes = |id: AccountId, view: &mut Value| {
        let contact = id.to_wbg0_string();
        match_inbox(&contact, view);
        // The vault requires a verified setup packet or text on this grant.
        // A failed preference write must never hide a completed operation.
        if request.remember_router {
            let saved = router.addr.parse().ok().and_then(|address| {
                db.remember_inbox_router_with_hint(
                    &contact,
                    address,
                    router.hop_pk,
                    unix_ms() / 1000,
                )
                .ok()
            });
            view["router_saved_until"] = json!(saved.as_ref().map(|hint| hint.expires_at));
            if let Some(hint) = saved {
                view["shared_route"] = json!(hint.shared_route);
            }
        }
    };
    let after_renewal = async |id, mut result: Value| {
        if result["accepted"] != true {
            return result;
        }
        // Confirmation is already durable. Recheck policy before opening
        // the successor tunnel. Never release replies carried through renewal.
        if request.receive_after_renewal {
            let receive = async {
                policy(root, &request.router)?;
                session(id).receive_only(false).await
            };
            match receive.await {
                Ok(check) => {
                    result["received"] = json!(check.received);
                    if check.linked_replies > 0 {
                        result["linked_replies"] = json!(check.linked_replies);
                    }
                    refresh_routes(id, &mut result);
                }
                Err(_) => result["receive_failed"] = json!(true),
            }
        }
        with_inbox_window(db, id, result)
    };
    let renewal_view = |view| renewal_summary(db, &request, view);
    let reply = match request.action {
        Operation::RenewInbox if !request.additional.is_empty() => {
            let contacts = request.batch_contacts()?;
            let duration = request.inbox_duration.ok_or_else(invalid)?;
            let now = unix_ms() / 1000;
            let batch = match request.reviewed_until {
                Some(until) => db.recover_private_renewals(
                    &contacts,
                    router.hop_pk,
                    duration,
                    until,
                    now,
                    &Envelopes,
                )?,
                None => db.prepare_private_renewals(
                    &contacts,
                    router.hop_pk,
                    duration,
                    request.missed_setup_until,
                    now,
                    &Envelopes,
                )?,
            };
            let mut requests = Vec::with_capacity(contacts.len());
            for (id, packet) in contacts.into_iter().zip(batch.packets) {
                let mut row = response(Outcome::Sealed(packet))?;
                row["contact"] = json!(id.to_wbg0_string());
                row["expires_at"] = json!(batch.expires_at);
                row["setup"] = json!(batch.setup);
                attach_request_qrs(&mut row);
                requests.push(row);
            }
            return Ok(json!({"requests":requests}));
        }
        Operation::RequestInbox if !request.additional.is_empty() => {
            let contacts = request.batch_contacts()?;
            let selection = if let Some(saved) = &request.saved_contact_flags {
                PrivateInboxContacts::Mixed {
                    contacts: &contacts,
                    saved,
                }
            } else if request.new_contact_ids {
                PrivateInboxContacts::Entered(&contacts)
            } else {
                PrivateInboxContacts::Saved(&contacts)
            };
            let (expires_at, packets) = db.request_private_inbox_batch(
                selection,
                router.hop_pk,
                request.inbox_duration.ok_or_else(invalid)?,
                request.reviewed_until,
                unix_ms() / 1000,
                &Envelopes,
            )?;
            let mut requests = Vec::with_capacity(contacts.len());
            for (id, packet) in contacts.into_iter().zip(packets) {
                let mut row = response(Outcome::Sealed(packet))?;
                row["contact"] = json!(id.to_wbg0_string());
                row["expires_at"] = json!(expires_at);
                attach_request_qrs(&mut row);
                requests.push(with_inbox_window(db, id, row));
            }
            return Ok(json!({"requests":requests}));
        }
        Operation::SendRequestInbox | Operation::SendRenewalInbox
            if !request.additional.is_empty() =>
        {
            let contacts = request.batch_contacts()?;
            let duration = request.inbox_duration.ok_or_else(invalid)?;
            let now = unix_ms() / 1000;
            let kind = if request.action == Operation::SendRenewalInbox {
                InboxProposal::Renewal
            } else {
                InboxProposal::Initial
            };
            let pin = router.hop_pk;
            // Revalidate and seal the whole selection before any transfer.
            // A missing retry must never fall through to a new request.
            let attempts: Vec<_> = if let Some(until) = request.reviewed_until {
                let retries = match kind {
                    InboxProposal::Initial => {
                        db.retry_shared_inboxes(&contacts, pin, duration, until, now, &Envelopes)?
                    }
                    InboxProposal::Renewal => {
                        db.retry_shared_renewals(&contacts, pin, duration, until, now, &Envelopes)?
                    }
                };
                retries
                    .into_iter()
                    .map(|item| (item.contact, item.expires_at, Some(item)))
                    .collect()
            } else {
                let end = match (kind, request.missed_setup_until) {
                    (InboxProposal::Renewal, Some(until)) => {
                        db.renew_missed_inboxes(&contacts, pin, duration, until, now)?
                    }
                    (InboxProposal::Renewal, None) => {
                        db.renew_shared_inboxes(&contacts, pin, duration, now)?
                    }
                    (InboxProposal::Initial, _) => {
                        db.request_shared_inboxes(&contacts, pin, duration, now)?
                    }
                };
                contacts.into_iter().map(|id| (id, end, None)).collect()
            };
            // Read before sending. Routing can advance the observation time
            // past this request's timestamp while waiting for the network.
            let reminders = if kind == InboxProposal::Renewal {
                db.pending_inbox_renewals(now)?
            } else {
                Vec::new()
            };
            // Transport failures leave each signed request available for retry.
            let mut requests =
                futures_util::future::join_all(attempts.into_iter().map(|(id, expires_at, retry)| async move {
                    let sent = send_proposal(id, kind, retry).await;
                    let result = json!({"contact":id.to_wbg0_string(), "sent":sent, "expires_at":expires_at});
                    if kind == InboxProposal::Initial {
                        with_inbox_window(db, id, result)
                    } else {
                        result
                    }
                }))
                .await;
            for row in &mut requests {
                if let Some(reminder) = reminders.iter().find(|r| row["contact"] == r.contact)
                    && let Some(setup) = &reminder.setup
                {
                    row["setup"] = json!(setup);
                }
            }
            return Ok(json!({"requests":requests}));
        }
        Operation::FetchInbox => {
            let prepare =
                |id| crate::device_live::prepare_renewal_check(root, db, id, &router, policy);
            if request.additional.is_empty() {
                let accepted = prepare(contact)?.await?;
                return Ok(renewal_view(
                    after_renewal(contact, json!({"accepted":accepted})).await,
                ));
            }
            let contacts = request.batch_contacts()?;
            let listeners = contacts
                .iter()
                .copied()
                .map(prepare)
                .collect::<Result<Vec<_>>>()?;
            // Start each opted-in receive as soon as its own proof arrives.
            let confirmations =
                futures_util::future::join_all(contacts.into_iter().zip(listeners).map(
                    async |(id, listener)| {
                        let mut row = match listener.await {
                            Ok(accepted) => after_renewal(id, json!({"accepted":accepted})).await,
                            Err(_) => json!({"accepted":false,"failed":true}),
                        };
                        row["contact"] = json!(id.to_wbg0_string());
                        row
                    },
                ))
                .await;
            return Ok(renewal_view(json!({"confirmations":confirmations})));
        }
        Operation::SyncHistory if !request.additional.is_empty() => {
            let ids: Vec<_> = request
                .batch_contacts()?
                .iter()
                .map(|id| id.to_wbg0_string())
                .collect();
            // Check the entire selection before opening any tunnel. Each pull
            // also rechecks its own grant and commits only its own signed page.
            let grants = db.history_subscriptions(router.hop_pk)?;
            if !ids
                .iter()
                .all(|id| grants.iter().any(|s| s.contact() == id))
            {
                return Err(invalid());
            }
            let histories =
                futures_util::future::join_all(ids.iter().map(
                    async |id| match history(id).await {
                        Ok(sync) => {
                            let mut view = history_view(id, sync);
                            view["contact"] = json!(id);
                            view
                        }
                        Err(_) => json!({"contact":id, "failed":true}),
                    },
                ))
                .await;
            return selected_summary(db, &request, json!({"histories":histories}));
        }
        Operation::SyncHistory => {
            let id = contact.to_wbg0_string();
            return checked_chat(db, &request, history_view(&id, history(&id).await?));
        }
        Operation::RequestInbox
        | Operation::RenewInbox
        | Operation::SendRequestInbox
        | Operation::SendRenewalInbox
        | Operation::FinishInbox
        | Operation::CancelInbox => {
            let mut result = request.change_inbox(db, contact, router.hop_pk)?;
            if matches!(
                request.action,
                Operation::SendRequestInbox | Operation::SendRenewalInbox
            ) {
                let kind = if request.action == Operation::SendRequestInbox {
                    InboxProposal::Initial
                } else {
                    InboxProposal::Renewal
                };
                let sent = send_proposal(contact, kind, None).await;
                // Even if the original is offline, retain the same draft
                // and its private code for a retry or manual approval.
                result["sent"] = json!(sent);
            }
            if request.action == Operation::FinishInbox {
                return Ok(renewal_view(after_renewal(contact, result).await));
            }
            if matches!(
                request.action,
                Operation::RequestInbox | Operation::SendRequestInbox
            ) {
                attach_request_qrs(&mut result);
                return Ok(with_inbox_window(db, contact, result));
            }
            return Ok(result);
        }
        Operation::CheckInbox | Operation::ReceiveInbox => None,
        Operation::ReplyInbox => Some(zeroize::Zeroizing::new(std::mem::take(&mut request.input))),
        _ => return Err(invalid()),
    };
    let sync = request.history_consent == Some(true);
    if request.action == Operation::CheckInbox && request.queue_after.is_some() {
        // The linked action holds account_transition through the exchange.
        // Resolve the full queue (including a sealed head with seven drafts)
        // under that lease before opening a tunnel or releasing any reply.
        let current = session(contact).review_queue(None)?;
        if current.queue_after != Some(request.queue_revision()?)
            || current.renewing
            || current.needs_reapproval
            || current.remote.is_none()
        {
            return Err(invalid());
        }
    }
    let check = async |id: AccountId, text: Option<zeroize::Zeroizing<String>>| -> Result<Value> {
        let inbox = session(id);
        let receive_only = request.action == Operation::ReceiveInbox;
        let listen = async {
            if request.wait_for_setup {
                inbox.wait_for_setup().await
            } else if receive_only {
                inbox.receive_only(request.wait_for_text).await
            } else if request.wait_after_reply && request.action == Operation::CheckInbox {
                inbox.send_reviewed_and_wait().await
            } else if request.wait_after_reply {
                inbox.send_reply(text.ok_or_else(invalid)?, true).await
            } else {
                inbox.check(text).await
            }
        };
        let mut view = if sync {
            // A missing original must not prevent delivery from the contact.
            let contact = id.to_wbg0_string();
            let (result, progress) = tokio::join!(listen, history(&contact));
            combined_summary(result, progress)?
        } else {
            inbox_summary(&listen.await?)
        };
        // An established inbox alone cannot authorize replacing its saved
        // address with one used for a send that is still awaiting a receipt.
        if view["failed"] != true
            && view["queued_offline"] != true
            && !(view["wait_interrupted"] == true && request.action != Operation::ReplyInbox)
            && (request.action != Operation::ReplyInbox || confirmed_reply(&view))
        {
            refresh_routes(id, &mut view);
        } else if view["pending"] == true && view["failed"] != true {
            // A missing receipt can leave a local queue to review. Only
            // suggest an already saved match, never save the attempted route.
            match_inbox(&id.to_wbg0_string(), &mut view);
        }
        Ok(view)
    };
    if !request.additional.is_empty() {
        let contacts = request.batch_contacts()?;
        // Verify every grant against the same pin before opening any tunnel.
        for id in &contacts {
            if request.wait_for_setup {
                session(*id).pending_setup()?;
            } else {
                session(*id).ready(false)?;
            }
        }
        let checks = futures_util::future::join_all(contacts.into_iter().map(|id| async move {
            // Once checks start, one unavailable contact must not discard
            // another's receipt. Keep message bodies out of the summary.
            let mut view = check(id, None)
                .await
                .unwrap_or_else(|_| json!({"failed":true}));
            view["contact"] = json!(id.to_wbg0_string());
            view
        }))
        .await;
        return selected_summary(db, &request, json!({"checks":checks}));
    }
    if sync {
        session(contact).ready(false)?;
    }
    let mut view = check(contact, reply).await?;
    if view["pending"] == true {
        queue_details(&mut view, session(contact).ready(false)?.as_ref());
    }
    checked_chat(db, &request, view)
}

fn confirmed_reply(view: &Value) -> bool {
    view["delivered"] == true && view["pending"] == false && view["can_reply"] == true
}

#[cfg(feature = "android-inbox-lab")]
fn background_ready(
    action: Operation,
    reviewed_queue: bool,
    foreground: &[AccountId],
    selected: &[AccountId],
    view: &Value,
) -> bool {
    // A reviewed send uses CheckInbox on the wire. An ordinary check can
    // leave drafts pending, but a send must finish before offering to close.
    if reviewed_queue {
        return action == Operation::CheckInbox
            && foreground.len() == 1
            && selected == foreground
            && confirmed_reply(view)
            && view["confirmed_replies"].as_u64().is_some_and(|n| n > 0)
            && view.get("failed").is_none()
            && view.get("wait_interrupted").is_none();
    }
    match action {
        // The contact must confirm delivery before we offer to close the app.
        Operation::ReplyInbox => confirmed_reply(view),
        Operation::CheckInbox | Operation::ReceiveInbox => {
            if foreground.len() == 1 {
                return view["received"].is_u64()
                    && view.get("failed").is_none()
                    && view.get("wait_interrupted").is_none();
            }
            // Match the complete ordered group from join_all. Only an explicit
            // failure outside the requested schedule can be skipped.
            view["checks"].as_array().is_some_and(|rows| {
                rows.len() == foreground.len()
                    && rows.iter().zip(foreground).all(|(row, id)| {
                        row["contact"] == id.to_wbg0_string()
                            && match row.get("failed") {
                                Some(Value::Bool(true)) => !selected.contains(id),
                                None => {
                                    row["received"].is_u64()
                                        && (row.get("wait_interrupted").is_none()
                                            || (row["wait_interrupted"] == true
                                                && !selected.contains(id)))
                                }
                                _ => false,
                            }
                    })
            })
        }
        _ => false,
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct Resume {
    passphrase: String,
    #[serde(default)]
    read_new_if_single: bool,
    #[serde(default)]
    read_last_chat: bool,
    #[serde(default)]
    read_linked_replies_if_single: bool,
    #[serde(default)]
    read_activity_if_single: bool,
    #[serde(default)]
    review_queue_if_single: bool,
    #[serde(default)]
    reopen_update: bool,
}

impl Resume {
    fn page(&self) -> Result<super::device_link::ResumePage> {
        use super::device_link::ResumePage;
        let mut choices = [
            (self.read_new_if_single, ResumePage::OnlyUnread),
            (self.read_last_chat, ResumePage::LastChat),
            (
                self.read_linked_replies_if_single,
                ResumePage::OnlyLinkedReplies,
            ),
            (self.read_activity_if_single, ResumePage::OnlyActivity),
            (self.review_queue_if_single, ResumePage::OnlyQueue),
            (self.reopen_update, ResumePage::PendingUpdate),
        ]
        .into_iter()
        .filter_map(|(selected, page)| selected.then_some(page));
        let page = choices.next().unwrap_or_default();
        if choices.next().is_some() {
            return Err(invalid());
        }
        Ok(page)
    }
}

impl DaemonCore {
    /// Private link resume. Never accept a policy or router from the request.
    pub(crate) async fn resume_inboxes(&self, body: &[u8], desktop: Option<u64>) -> Result<Value> {
        if body.len() > 24 * 1024 {
            return Err(DaemonError::PayloadTooLarge);
        }
        let mut auth: Resume = serde_json::from_slice(body).map_err(|_| invalid())?;
        let page = auth.page()?;
        let generation = *self.vault_lock_generation.borrow();
        let policy: fn(&Path, &str) -> Result<wbg_overlay::RouteHop> = match desktop {
            #[cfg(target_os = "linux")]
            Some(g)
                if g == generation && self.desktop_inbox_mode(g).await == Some("desktop_link") =>
            {
                network::device_relay
            }
            None if self.mobile_device_text_mode().await == Some("setup") => {
                network::phone_inbox_router
            }
            _ => return Err(invalid()),
        };
        self.device_link(
            super::device_link::DeviceLink::Resume {
                passphrase: std::mem::take(&mut auth.passphrase),
                include_contacts: true,
                page,
                router_policy: Some(policy),
            },
            Some(generation),
        )
        .await
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn desktop_inbox_mode(&self, generation: u64) -> Option<&'static str> {
        if self.config.mobile_media_controls
            || self.config.relay_enabled
            || self.managed_mesh()
            || self.network.strict()
            || self.network.offline()
            || self.overlay.mesh_restricted()
        {
            return None;
        }
        let guard = self.unlocked.lock().await;
        if *self.vault_lock_generation.borrow() != generation || *self.shutdown_tx.borrow() {
            return None;
        }
        match guard.as_ref() {
            Some(rt) if !rt.roster().managed() => Some("desktop_account"),
            None if self.vault_status() == VaultStatus::Missing => Some("desktop_link"),
            _ => None,
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn desktop_inbox(&self, body: &[u8], generation: u64) -> Result<Value> {
        let request = Request::parse(body)?;
        let mode = self
            .desktop_inbox_mode(generation)
            .await
            .ok_or_else(invalid)?;
        self.device_text_action(request, generation, mode).await
    }

    pub(crate) async fn mobile_device_text_mode(&self) -> Option<&'static str> {
        if !self.config.mobile_media_controls
            || self.config.relay_enabled
            || self.network.strict()
            || self.overlay.mesh_restricted()
        {
            return None;
        }
        let guard = self.unlocked.lock().await;
        if let Some(rt) = guard.as_ref() {
            if rt.roster().managed() {
                return None;
            }
            return if self.network.offline() {
                Some("account")
            } else {
                (self.network.default_phone_mode() || self.network.relay_only())
                    .then_some("phone_owner")
            };
        }
        if self.vault_status() != VaultStatus::Missing {
            return None;
        }
        if self.network.offline() {
            Some("linked")
        } else {
            self.network.default_phone_mode().then_some("setup")
        }
    }

    pub(crate) async fn mobile_device_text(&self, body: &[u8]) -> Result<Value> {
        let request = Request::parse(body)?;
        let generation = *self.vault_lock_generation.borrow();
        let mode = self.mobile_device_text_mode().await.ok_or_else(invalid)?;
        self.device_text_action(request, generation, mode).await
    }

    fn owner_history_action(
        &self,
        rt: &super::UnlockedRuntime,
        key: &[u8; 32],
        request: &Request,
    ) -> Result<Value> {
        use wbg_vault::vault::device_link::{chat::Handoff, history::feed::Route};
        match request.action {
            Operation::ReviewHistory => {
                let access: Vec<_> = rt.vault.history_access(&request.contact)?.into_iter().map(|entry| {
                    json!({"device":hex::encode(entry.device), "shared":entry.shared, "paused":entry.paused,
                        "sync_requested":entry.sync_requested})
                }).collect();
                Ok(json!({"access":access}))
            }
            Operation::ReviewDeviceHistory => {
                let access = rt.vault.device_history_access(key)?;
                for contact in &access.contacts {
                    let record = rt.authorized_dm_contact(contact)?;
                    if self.config.mobile_media_controls && !record.verified {
                        return Err(invalid());
                    }
                }
                Ok(json!({
                    "device":hex::encode(key), "paused":access.paused, "contacts":access.contacts,
                    "sync_requested":access.sync_requested
                }))
            }
            Operation::StopHistory => {
                rt.vault
                    .stop_history_sharing(&rt.identity, key, &request.contact)?;
                Ok(json!({"stopped":true}))
            }
            Operation::ShareHistory => {
                let dir = &self.config.data_dir;
                let relay = if self.config.mobile_media_controls {
                    self.network.phone_owner_router(dir, &request.router)?
                } else {
                    network::device_relay(dir, &request.router)?
                };
                let route = Route {
                    relay: relay.hop_pk,
                    owner: self.overlay.hop_public_key(),
                };
                let now = unix_ms() / 1000;
                let wire = if request.additional.is_empty() {
                    rt.vault.share_linked_history(
                        &rt.identity,
                        key,
                        &request.input,
                        (&request.contact, route),
                        now,
                        |recipient, bytes| Envelopes.seal(recipient, bytes),
                    )?
                } else {
                    let mut contacts = vec![request.contact.as_str()];
                    for contact in &request.additional {
                        rt.authorized_dm_contact(contact)?;
                        contacts.push(contact.as_str());
                    }
                    rt.vault.share_linked_histories(
                        &rt.identity,
                        key,
                        &request.input,
                        (&contacts, route),
                        now,
                        |recipient, bytes| Envelopes.seal(recipient, bytes),
                    )?
                };
                let code = super::device_link::history_code(&wire);
                // Same public invitation as router invite --qr. Never put
                // account details or the encrypted copy in the router code.
                Ok(json!({
                    "code": code, "shared": 1 + request.additional.len(),
                    "copy_qrs": super::device_link::history_qrs(&code),
                    "router_qr": super::device_link::qr(&relay.to_peer_spec()).ok(),
                }))
            }
            _ => Err(invalid()),
        }
    }

    async fn device_text_action(
        &self,
        mut request: Request,
        generation: u64,
        mode: &str,
    ) -> Result<Value> {
        let key = request.validate()?;
        if !request.allowed_in(mode) {
            return Err(invalid());
        }
        if request.linked {
            let offline = mode == "linked";
            let lease = Arc::clone(&self.account_transition)
                .try_lock_owned()
                .map_err(|_| DaemonError::LocalRequestBusy)?;
            if self.vault_status() != VaultStatus::Missing
                || self.unlocked.lock().await.is_some()
                || *self.shutdown_tx.borrow()
                || *self.vault_lock_generation.borrow() != generation
            {
                return Err(DaemonError::VaultLocked);
            }
            let dir = self.config.data_dir.clone();
            if request.inbox() || request.history() {
                let mut shutdown = self.shutdown_tx.subscribe();
                let (db, request, _lease) = tokio::task::spawn_blocking(move || {
                    let db = open_link(&dir, &request, key)?;
                    request.passphrase.zeroize();
                    Ok::<_, DaemonError>((db, request, lease))
                })
                .await
                .map_err(|_| DaemonError::Io)??;
                if *shutdown.borrow() {
                    return Err(DaemonError::VaultLocked);
                }
                #[cfg(feature = "android-inbox-lab")]
                let background = if request.background_consent {
                    let router = network::linked_mail_router(&self.config.data_dir)?;
                    if router.to_peer_spec() != request.router || self.linked_mail.get().is_none() {
                        return Err(invalid());
                    }
                    Some((
                        request.action,
                        request.queue_after.is_some(),
                        request.wait_for_setup,
                        request.background_batch()?,
                        router,
                    ))
                } else {
                    None
                };
                let syncing = request.history_consent == Some(true);
                let refresh_replies = syncing
                    || matches!(
                        request.action,
                        Operation::ReplyInbox
                            | Operation::StageInbox
                            | Operation::QueueInbox
                            | Operation::ApplyStopInbox
                    );
                let result = tokio::select! {
                    biased;
                    _ = shutdown.changed() => return Err(DaemonError::VaultLocked),
                    result = linked_inbox(&self.config.data_dir,&db,request,mode) => result,
                };
                // One pull can lock the entire link while other inbox checks
                // finish. Discard even successful sibling results in that case.
                if syncing
                    && matches!(
                        db.device_link_state(unix_ms() / 1000)?,
                        LinkState::Revoked { .. }
                    )
                {
                    return Ok(json!({"link_revoked":true}));
                }
                let mut view = result?;
                if refresh_replies && let Ok(expired) = db.expired_inbox_replies(unix_ms() / 1000) {
                    view["expired_replies"] = json!(expired);
                }
                #[cfg(feature = "android-inbox-lab")]
                if let Some((action, reviewed_queue, after_setup, (foreground, contacts), router)) =
                    background
                {
                    // Keep completed foreground deliveries visible even if one
                    // permission expired or the launcher stopped during the check.
                    let offered =
                        background_ready(action, reviewed_queue, &foreground, &contacts, &view)
                            && super::mobile_mail::linked::issue_batch(
                                &self.config.data_dir,
                                &db,
                                &contacts,
                                &router,
                                after_setup,
                            )
                            .is_ok_and(|batch| {
                                self.linked_mail
                                    .get()
                                    .is_some_and(|tx| tx.try_send(batch).is_ok())
                            });
                    if !offered {
                        view["background_unavailable"] = json!(true);
                    } else if contacts.len() < foreground.len() {
                        view["background_offered"] = json!(contacts.len());
                    }
                }
                return Ok(view);
            }
            return tokio::task::spawn_blocking(move || {
                let _lease = lease;
                linked_action(&dir, &request, key, offline)
            })
            .await
            .map_err(|_| DaemonError::Io)?;
        }
        self.account_text_action(request, generation, mode, key)
            .await
    }

    async fn account_text_action(
        &self,
        mut request: Request,
        generation: u64,
        mode: &str,
        key: [u8; 32],
    ) -> Result<Value> {
        let auth = PassphraseRequest {
            passphrase: std::mem::take(&mut request.passphrase),
        };
        self.check_open_passphrase(auth, Some(generation)).await?;
        // Accepting for a contact enables ongoing delivery from this phone.
        // A manual pin in Phone only mode can issue an approval but cannot
        // authorize the contact's outgoing traffic.
        let contact_delivery = matches!(
            request.action,
            Operation::AcceptInbox
                | Operation::DeliverInbox
                | Operation::ReplaceInbox
                | Operation::RetrySetupInbox
                | Operation::RetryConfirmationInbox
        );
        let send_approval = request.action == Operation::SendApprovalInbox;
        let forward = matches!(
            request.action,
            Operation::ForwardRequestInbox | Operation::ForwardRenewalInbox
        );
        let phone_review = mode == "phone_owner"
            && matches!(
                request.action,
                Operation::ReviewInbox | Operation::ReviewDeviceInbox
            );
        let phone_accept = mode == "phone_owner"
            && matches!(
                request.action,
                Operation::AcceptRequestInbox | Operation::AcceptReceivedInbox
            );
        let mobile_delivery = mode == "phone_owner"
            && (contact_delivery
                || phone_review
                || phone_accept
                || send_approval
                || forward
                || request.action == Operation::ShareHistory);
        if mobile_delivery && !self.network.relay_only() {
            return Err(invalid());
        }
        // A selection from Mesh may be stale by the time the owner confirms.
        // Never fall back to the manual address path for a disconnected pin.
        if request.require_connected_pin
            || send_approval
            || mobile_delivery
            || (mode == "phone_owner"
                && request.action == Operation::ApproveInbox
                && self.network.relay_only())
        {
            let dir = &self.config.data_dir;
            let hop = network::device_relay(dir, &request.router)
                .map_err(|_| DaemonError::RelayKeyMismatch)?;
            if !crate::config::read_saved_relays(dir)?.contains(&request.router)
                || self.overlay.live_relay_recommendation(&hop).await != Some(false)
            {
                return Err(DaemonError::RelayKeyMismatch);
            }
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if *self.vault_lock_generation.borrow() != generation
            || rt.account_id_str != request.account
            || rt.roster().managed()
            || *self.shutdown_tx.borrow()
        {
            return Err(DaemonError::VaultLocked);
        }
        if !matches!(
            request.action,
            Operation::Revoke
                | Operation::ReviewDeviceInbox
                | Operation::ReviewApprovalsInbox
                | Operation::ReviewDeviceHistory
        ) {
            let primary = rt.authorized_dm_contact(&request.contact)?;
            if request.action == Operation::ReviewChatApprovalsInbox
                && !request.additional.is_empty()
            {
                // Require verification even on accounts that permit unverified DMs.
                if !primary.verified {
                    return Err(invalid());
                }
                for id in &request.additional {
                    if !rt.authorized_dm_contact(id)?.verified {
                        return Err(invalid());
                    }
                }
            }
        }
        // These local permission summaries need no router.
        if request.action == Operation::ReviewChatApprovalsInbox {
            return request.review_chat_approvals(&rt.vault, &key, unix_ms() / 1000);
        }
        if request.action == Operation::ReviewApprovalsInbox {
            if let Some(ids) = &request.find_contacts {
                for id in ids {
                    if !rt.authorized_dm_contact(id)?.verified {
                        return Err(invalid());
                    }
                }
                return request.approved_search(&rt.vault, &key, unix_ms() / 1000);
            }
            let review = rt.vault.owner_inbox_approvals(&key, unix_ms() / 1000)?;
            for approval in &review.approvals {
                rt.authorized_dm_contact(&approval.contact)?;
            }
            return Ok(json!({"device":hex::encode(key), "paused":review.paused,
                "approvals":review.approvals}));
        }
        if request.action == Operation::ReviewDestinationsInbox {
            return request.review_destinations(&rt.vault, &rt.identity, unix_ms() / 1000);
        }
        if request.action == Operation::StopDeliveryInbox {
            let notice = rt.vault.stop_inbox_delivery(
                &rt.identity,
                request.contact_id()?,
                &key,
                &request.delivery_revision()?,
                unix_ms() / 1000,
                &Envelopes,
            )?;
            return Ok(stopped_inbox_response(notice));
        }
        if request.history() && matches!(mode, "desktop_account" | "phone_owner") {
            return self.owner_history_action(rt, &key, &request);
        }
        if matches!(
            request.action,
            Operation::ApproveInbox | Operation::ReviewDeviceInbox
        ) || contact_delivery
            || mobile_delivery
            || forward
            || send_approval
        {
            let dir = &self.config.data_dir;
            let router = match mode {
                "phone_owner" => self.network.phone_owner_router(dir, &request.router)?,
                #[cfg(target_os = "linux")]
                "desktop_account" => network::device_relay(dir, &request.router)?,
                _ => return Err(invalid()),
            };
            let pin = router.hop_pk;
            if request.action == Operation::ReviewDeviceInbox {
                // Review only this device's signed requests on the selected
                // route. Each approval still needs its own reviewed deadline.
                let route = wbg_vault::vault::device_link::history::feed::Route {
                    relay: pin,
                    owner: self.overlay.hop_public_key(),
                };
                let reviews = rt.vault.review_device_inbox_requests(
                    &rt.identity,
                    &key,
                    route,
                    unix_ms() / 1000,
                )?;
                let mut offers = Vec::with_capacity(reviews.len());
                for (id, item) in reviews {
                    rt.authorized_dm_contact(&id)?;
                    offers.push(inbox_offer(item, Some(&id)));
                }
                return Ok(json!({"offers":offers}));
            }
            let contact = request.contact_id()?;
            if phone_review {
                let now = unix_ms() / 1000;
                if request.check_signal.is_some() {
                    return request.review_signal(&rt.vault, &rt.identity, pin, now);
                }
                let route = wbg_vault::vault::device_link::history::feed::Route {
                    relay: pin,
                    owner: self.overlay.hop_public_key(),
                };
                let offers: Vec<_> = rt
                    .vault
                    .review_inbox_requests(&rt.identity, contact, route, now, &Envelopes)?
                    .into_iter()
                    .map(|item| inbox_offer(item, Some(&request.contact)))
                    .collect();
                let retries = Request::review_retries(&rt.vault, &rt.identity, contact, pin, now)?;
                return Ok(json!({"offers":offers, "retries":retries}));
            }
            if forward {
                let kind = if request.action == Operation::ForwardRequestInbox {
                    InboxProposal::Initial
                } else {
                    InboxProposal::Renewal
                };
                let route = wbg_vault::vault::device_link::history::feed::Route {
                    relay: pin,
                    owner: self.overlay.hop_public_key(),
                };
                let selection = (
                    route,
                    request.inbox_duration.ok_or_else(invalid)?,
                    kind,
                    request.reviewed_until,
                );
                let vault = Arc::clone(&rt.vault);
                let (approval, packet) = vault.forward_received_proposal(
                    &rt.identity,
                    &key,
                    contact,
                    selection,
                    unix_ms() / 1000,
                    &Envelopes,
                )?;
                drop(guard);
                return self
                    .deliver_approval(
                        &vault,
                        &request.contact,
                        pin,
                        key,
                        generation,
                        (approval, packet),
                    )
                    .await;
            }
            if phone_accept {
                let result = self.account_inbox_action(rt, &request, key, pin)?;
                self.outbox_notify.notify_one();
                return Ok(result);
            }
            if send_approval {
                let packet = device_chat::from_code(&request.input)?;
                let duration = request.inbox_duration.ok_or_else(invalid)?;
                let vault = Arc::clone(&rt.vault);
                let (approval, sealed) = vault.forward_reviewed_inbox_code(
                    &rt.identity,
                    &key,
                    contact,
                    (
                        packet.as_wire_bytes(),
                        pin,
                        duration,
                        request.reviewed_until,
                    ),
                    unix_ms() / 1000,
                    &Envelopes,
                )?;
                drop(guard);
                return self
                    .deliver_approval(
                        &vault,
                        &request.contact,
                        pin,
                        key,
                        generation,
                        (approval, sealed),
                    )
                    .await;
            }
            if matches!(
                request.action,
                Operation::RetrySetupInbox | Operation::RetryConfirmationInbox
            ) {
                let now = unix_ms() / 1000;
                let until = if let Some(review) = request.reviewed_retry {
                    rt.vault
                        .retry_reviewed_inbox(&rt.identity, contact, key, pin, now, review)?
                } else if request.action == Operation::RetryConfirmationInbox {
                    rt.vault
                        .retry_inbox_confirmation(&rt.identity, contact, key, pin, now)?
                } else {
                    rt.vault
                        .retry_inbox_setup(&rt.identity, contact, key, pin, now)?
                };
                self.outbox_notify.notify_one();
                return Ok(json!({"setup_until":until}));
            }
            let packet = device_chat::from_code(&request.input)?;
            let wire = packet.as_wire_bytes();
            let duration = request.inbox_duration.unwrap_or_default();
            let command = match request.action {
                Operation::ApproveInbox => Command::ApproveInbox(key, wire, pin, duration),
                Operation::AcceptInbox => {
                    Command::Peer(key, Action::AcceptInbox(wire, pin, duration))
                }
                Operation::ReplaceInbox => {
                    Command::Peer(key, Action::ReplaceInbox(wire, pin, duration))
                }
                Operation::DeliverInbox => {
                    Command::Peer(key, Action::DeliverInbox(wire, pin, duration))
                }
                _ => return Err(invalid()),
            };
            let result = device_chat::account_action(&rt.vault, &rt.identity, contact, command)?;
            if contact_delivery {
                self.outbox_notify.notify_one();
                if request.action == Operation::ReplaceInbox {
                    return inbox_acceptance_response(result);
                }
                return inbox_delivery_response(
                    result,
                    &rt.vault,
                    &rt.identity,
                    contact,
                    key,
                    pin,
                    unix_ms() / 1000,
                );
            }
            return inbox_approval_response(result);
        }
        #[cfg(target_os = "linux")]
        if mode == "desktop_account" {
            let pin = network::device_relay(&self.config.data_dir, &request.router)?.hop_pk;
            if request.action == Operation::ReviewInbox {
                // The primary contact was checked above. Apply the same
                // account policy to the entire selection before reading it.
                for id in &request.additional {
                    rt.authorized_dm_contact(id)?;
                }
                let route = wbg_vault::vault::device_link::history::feed::Route {
                    relay: pin,
                    owner: self.overlay.hop_public_key(),
                };
                return request.review_inboxes(&rt.vault, &rt.identity, route, unix_ms() / 1000);
            }
            if request.action == Operation::RecoverInbox {
                let vault = Arc::clone(&rt.vault);
                let payload = vault.recall_device_notice(
                    &rt.identity,
                    &key,
                    request.contact_id()?,
                    pin,
                    unix_ms() / 1000,
                    &Envelopes,
                )?;
                drop(guard);
                let revoked = self
                    .check_missed_revocation(
                        &vault,
                        &request.contact,
                        pin,
                        payload,
                        key,
                        generation,
                    )
                    .await?;
                return Ok(json!({"revoked": revoked}));
            }
            return self.account_inbox_action(rt, &request, key, pin);
        }
        request.exchange(&rt.vault, Some(&rt.identity), key)
    }

    async fn deliver_approval(
        &self,
        vault: &Arc<VaultDb>,
        contact: &str,
        pin: [u8; 32],
        key: [u8; 32],
        generation: u64,
        (approval, packet): (Vec<u8>, Vec<u8>),
    ) -> Result<Value> {
        let sent = self
            .send_inbox_approval(vault, contact, pin, key, generation, packet)
            .await;
        if *self.vault_lock_generation.borrow() != generation || *self.shutdown_tx.borrow() {
            return Err(DaemonError::VaultLocked);
        }
        let mut view = inbox_approval_response(Outcome::Sealed(approval))?;
        view["sent"] = json!(sent);
        Ok(view)
    }

    fn account_inbox_action(
        &self,
        rt: &super::UnlockedRuntime,
        request: &Request,
        key: [u8; 32],
        pin: [u8; 32],
    ) -> Result<Value> {
        if request.action == Operation::ApproveRenewalInbox {
            let route = wbg_vault::vault::device_link::history::feed::Route {
                relay: pin,
                owner: self.overlay.hop_public_key(),
            };
            let selection = (
                route,
                request.inbox_duration.ok_or_else(invalid)?,
                InboxProposal::Renewal,
                None,
            );
            let approval = rt.vault.approve_received_proposal(
                &rt.identity,
                &key,
                request.contact_id()?,
                selection,
                unix_ms() / 1000,
                &Envelopes,
            )?;
            return inbox_approval_response(Outcome::Sealed(approval));
        }
        if matches!(
            request.action,
            Operation::AcceptRequestInbox | Operation::AcceptReceivedInbox
        ) {
            let duration = request.inbox_duration.ok_or_else(invalid)?;
            let action = if request.action == Operation::AcceptRequestInbox {
                Action::AcceptRequestInbox(pin, duration, request.reviewed_until)
            } else if request.start_after_missed_setup {
                Action::AcceptMissedSetup(
                    pin,
                    duration,
                    request.reviewed_until.ok_or_else(invalid)?,
                )
            } else {
                Action::AcceptReceivedInbox(pin, duration, request.reviewed_until)
            };
            let contact = request.contact_id()?;
            let outcome = device_chat::account_action(
                &rt.vault,
                &rt.identity,
                contact,
                Command::Peer(key, action),
            )?;
            return inbox_delivery_response(
                outcome,
                &rt.vault,
                &rt.identity,
                contact,
                key,
                pin,
                unix_ms() / 1000,
            );
        }
        Err(invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::NETWORK_PREFERENCES_FILENAME;
    use crate::device_chat::tests::vault;
    use crate::device_history::tests::{conversation_with, linked};
    use wbg_crypto::IdentityKeyPair;

    #[test]
    fn reopening_an_update_excludes_every_message_selection() {
        use super::super::device_link::ResumePage;
        let parse = |body| serde_json::from_value::<Resume>(body).unwrap().page();
        let request = json!({"passphrase":"fixture","reopen_update":true});
        assert!(parse(request.clone()).unwrap() == ResumePage::PendingUpdate);
        assert!(
            parse(json!({"passphrase":"fixture","review_queue_if_single":true})).unwrap()
                == ResumePage::OnlyQueue
        );
        for other in [
            "read_new_if_single",
            "read_last_chat",
            "read_linked_replies_if_single",
            "read_activity_if_single",
            "review_queue_if_single",
        ] {
            let mut mixed = request.clone();
            mixed[other] = json!(true);
            assert!(parse(mixed).is_err());
        }
    }

    #[test]
    fn combined_check_keeps_only_independently_confirmed_results() {
        use crate::device_feed::Progress;
        use crate::device_live::{CheckResult, ReplyState};

        let failed = || Err(DaemonError::RemoteTransportDisabled);
        for sync in [Progress::More, Progress::Current] {
            let expected = json!({"failed":true, "sync":sync});
            assert_eq!(combined_summary(failed(), Ok(sync)).unwrap(), expected);
        }
        for sync in [Progress::Waiting, Progress::Unconfigured, Progress::Revoked] {
            assert!(combined_summary(failed(), Ok(sync)).is_err());
        }
        let received = || {
            Ok(CheckResult {
                share_replies: true,
                needs_reapproval: false,
                reply: ReplyState::Ready,
                reply_count: 0,
                first_unsent: false,
                established: true,
                expires_at: 120,
                confirmed_replies: 2,
                delivered: true,
                wait_interrupted: false,
                received: 1,
                linked_replies: 2,
            })
        };
        let view = combined_summary(received(), Err(DaemonError::RemoteTransportDisabled)).unwrap();
        assert_eq!(view["sync"], "waiting");
        assert_eq!(view["delivered"], true);
        assert_eq!(view["confirmed_replies"], 2);
        assert_eq!(view["linked_replies"], 2);
        assert_eq!(view["share_replies"], true);
        for established in [false, true] {
            let held = inbox_summary(&CheckResult {
                share_replies: established,
                needs_reapproval: established,
                reply: ReplyState::Pending,
                reply_count: 2,
                first_unsent: true,
                established,
                expires_at: 120,
                confirmed_replies: usize::from(established),
                delivered: false,
                wait_interrupted: false,
                received: 0,
                linked_replies: 0,
            });
            assert_eq!(held["established"], established);
            assert_eq!(held.get("share_replies").is_some(), established);
            assert_eq!(held.get("needs_reapproval").is_some(), established);
            assert_eq!(held["pending"], true);
            assert_eq!(held["reply_count"], 2);
            assert_eq!(held.get("confirmed_replies").is_some(), established);
            assert_eq!(held["delivered"], false);
            assert_eq!(held["first_unsent"], true);
            assert!(held.get("queue_after").is_none());
            assert_eq!(held["can_reply"], false);
        }
        assert!(combined_summary(received(), Ok(Progress::Revoked)).is_err());
        assert!(combined_summary(Err(DaemonError::VaultLocked), Ok(Progress::Current)).is_err());
    }

    #[test]
    fn review_inbox_requires_an_original_device_and_cannot_grant_access() {
        let body = json!({
            "action":"review_inbox", "linked":false, "consent":true, "inbox_consent":true,
            "passphrase":"fixture", "device":"", "router":"127.0.0.1:9",
            "account":IdentityKeyPair::generate().unwrap().account_id().to_wbg0_string(),
            "contact":IdentityKeyPair::generate().unwrap().account_id().to_wbg0_string(),
        });
        let parse = |value: &Value| Request::parse(&serde_json::to_vec(value).unwrap()).unwrap();
        let mut by_device = body.clone();
        let mut targeted = body.clone();
        targeted["check_signal"] = json!("setup");
        assert!(parse(&targeted).validate().is_err());
        targeted["device"] = json!(hex::encode([7; 32]));
        assert_eq!(parse(&targeted).validate().unwrap(), [7; 32]);
        assert!(parse(&targeted).allowed_in("phone_owner"));
        assert!(parse(&targeted).allowed_in("desktop_account"));
        for (field, value) in [
            (
                "additional",
                json!([IdentityKeyPair::generate()
                    .unwrap()
                    .account_id()
                    .to_wbg0_string()]),
            ),
            ("action", json!("retry_setup_inbox")),
            ("linked", json!(true)),
            ("inbox_consent", json!(false)),
        ] {
            let mut changed = targeted.clone();
            changed[field] = value;
            assert!(parse(&changed).validate().is_err());
        }
        for invalid_kind in [Value::Null, json!("unknown")] {
            targeted["check_signal"] = invalid_kind;
            assert!(Request::parse(&serde_json::to_vec(&targeted).unwrap()).is_err());
        }
        let mut approval = body.clone();
        approval["device"] = json!(hex::encode([7; 32]));
        approval["action"] = json!("send_approval_inbox");
        approval["input"] = json!("fixture");
        assert!(parse(&approval).validate().is_err());
        approval["inbox_duration"] = json!("preview");
        assert!(parse(&approval).validate().is_ok());
        assert!(parse(&approval).allowed_in("phone_owner"));
        assert!(parse(&approval).allowed_in("desktop_account"));
        assert!(!parse(&approval).allowed_in("setup"));
        let mut retry = approval.clone();
        retry["reviewed_until"] = json!(900);
        assert!(parse(&retry).validate().is_ok());
        approval["input"] = json!("");
        assert!(parse(&approval).validate().is_err());
        for action in [
            "accept_request_inbox",
            "accept_received_inbox",
            "forward_request_inbox",
            "forward_renewal_inbox",
        ] {
            let mut accept = approval.clone();
            accept["action"] = json!(action);
            assert!(!parse(&accept).allowed_in("phone_owner"));
            accept["reviewed_until"] = json!(900);
            assert!(parse(&accept).allowed_in("phone_owner"));
            assert!(parse(&accept).validate().is_ok());
            accept["inbox_consent"] = json!(false);
            assert!(parse(&accept).validate().is_err());
        }
        let mut picked = body.clone();
        picked["require_connected_pin"] = json!(true);
        assert!(parse(&picked).allowed_in("desktop_account"));
        picked["linked"] = json!(true);
        assert!(!parse(&picked).allowed_in("desktop_link"));
        assert!(!parse(&picked).allowed_in("setup"));
        picked["linked"] = json!(false);
        picked["router"] = json!("");
        assert!(!parse(&picked).allowed_in("desktop_account"));
        by_device["action"] = json!("review_device_inbox");
        by_device["contact"] = json!("");
        by_device["device"] = json!(hex::encode([7; 32]));
        let mut approvals = by_device.clone();
        approvals["action"] = json!("review_approvals_inbox");
        assert!(parse(&approvals).validate().is_err());
        approvals["router"] = json!("");
        let local_review = parse(&approvals);
        assert_eq!(local_review.validate().unwrap(), [7; 32]);
        assert!(local_review.allowed_in("desktop_account"));
        assert!(local_review.allowed_in("phone_owner"));
        for mode in ["account", "linked", "desktop_link", "setup"] {
            assert!(!local_review.allowed_in(mode));
        }
        for (field, value) in [
            ("device", json!("")),
            ("contact", body["contact"].clone()),
            ("linked", json!(true)),
            ("input", json!("grant")),
            ("inbox_consent", json!(false)),
            ("history_consent", json!(true)),
            ("inbox_duration", json!("preview")),
        ] {
            let mut changed = approvals.clone();
            changed[field] = value;
            assert!(parse(&changed).validate().is_err(), "{field}");
        }
        let review = parse(&by_device);
        assert_eq!(review.validate().unwrap(), [7; 32]);
        assert!(review.allowed_in("desktop_account"));
        assert!(review.allowed_in("phone_owner"));
        let mut pinned = by_device.clone();
        pinned["require_connected_pin"] = json!(true);
        assert!(parse(&pinned).allowed_in("phone_owner"));
        pinned["additional"] = json!([body["contact"]]);
        assert!(!parse(&pinned).allowed_in("phone_owner"));
        for mode in ["account", "linked", "desktop_link", "setup"] {
            assert!(!review.allowed_in(mode));
        }
        for (field, value) in [
            ("contact", body["contact"].clone()),
            ("additional", json!([body["contact"]])),
            ("device", json!("")),
            ("router", json!("")),
            ("linked", json!(true)),
            ("inbox_consent", json!(false)),
            ("passphrase", json!("")),
            ("inbox_duration", json!("one_day")),
            ("reviewed_until", json!(900)),
            ("input", json!("approval")),
        ] {
            let mut bad = by_device.clone();
            bad[field] = value;
            assert!(parse(&bad).validate().is_err(), "{field}");
        }
        let request = parse(&body);
        assert!(request.validate().is_ok() && request.allowed_in("desktop_account"));
        assert!(request.allowed_in("phone_owner"));
        let mut group = body.clone();
        group["additional"] = json!([IdentityKeyPair::generate()
            .unwrap()
            .account_id()
            .to_wbg0_string()]);
        assert!(parse(&group).validate().is_ok());
        assert!(!parse(&group).allowed_in("phone_owner"));
        for mode in ["account", "linked", "desktop_link", "setup"] {
            assert!(!request.allowed_in(mode));
        }
        for (field, value) in [
            ("linked", json!(true)),
            ("device", json!(hex::encode([42; 32]))),
            ("inbox_duration", json!("one_day")),
            ("input", json!("approval")),
            ("inbox_consent", json!(false)),
            ("consent", json!(false)),
            ("additional", json!([body["contact"]])),
            ("passphrase", json!("")),
            ("action", json!("forward_request_inbox")),
            ("reviewed_until", json!(900)),
        ] {
            let mut changed = body.clone();
            changed[field] = value;
            assert!(parse(&changed).validate().is_err(), "{field}");
            changed["action"] = json!("review_destinations_inbox");
            changed["router"] = json!("");
            if field != "action" {
                assert!(parse(&changed).validate().is_err(), "{field}");
                changed["action"] = json!("review_chat_approvals_inbox");
                assert!(parse(&changed).validate().is_err(), "{field}");
            }
        }
        let mut local = body;
        local["action"] = json!("review_chat_approvals_inbox");
        assert!(parse(&local).validate().is_err());
        let mut chat = local.clone();
        chat["router"] = json!("");
        let review = parse(&chat);
        assert!(review.validate().is_ok() && review.allowed_in("desktop_account"));
        assert!(!review.allowed_in("phone_owner"));
        chat["history_consent"] = json!(false);
        assert!(parse(&chat).validate().is_err());
        chat["history_consent"] = json!(true);
        assert!(parse(&chat).validate().is_ok());
        assert!(parse(&chat).allowed_in("phone_owner"));
        chat["inbox_consent"] = json!(false);
        assert!(parse(&chat).validate().is_err());
        for mode in ["account", "linked", "desktop_link", "setup"] {
            assert!(!review.allowed_in(mode));
        }
        local["action"] = json!("review_destinations_inbox");
        assert!(parse(&local).validate().is_err());
        local["router"] = json!("");
        let request = parse(&local);
        assert!(request.validate().is_ok() && request.allowed_in("desktop_account"));
        assert!(request.allowed_in("phone_owner"));
        for mode in ["account", "linked", "desktop_link", "setup"] {
            assert!(!request.allowed_in(mode));
        }
        local["delivery_revision"] = json!(hex::encode([22; 32]));
        assert!(parse(&local).validate().is_err());
        local["action"] = json!("stop_delivery_inbox");
        assert!(parse(&local).validate().is_err());
        local["device"] = json!(hex::encode([42; 32]));
        let stop = parse(&local);
        assert!(stop.validate().is_ok() && stop.allowed_in("desktop_account"));
        assert!(stop.allowed_in("phone_owner"));
        assert!(!stop.allowed_in("desktop_link") && !stop.allowed_in("account"));
        for (field, value) in [
            ("delivery_revision", json!(null)),
            ("delivery_revision", json!("invalid")),
            ("linked", json!(true)),
            ("inbox_consent", json!(false)),
            ("passphrase", json!("")),
            ("router", json!("127.0.0.1:9")),
            ("additional", json!([local["contact"]])),
        ] {
            let mut invalid = local.clone();
            invalid[field] = value;
            assert!(parse(&invalid).validate().is_err(), "{field}");
        }
        local["action"] = json!("apply_stop_inbox");
        local["delivery_revision"] = json!(null);
        local["linked"] = json!(true);
        local["input"] = json!("sealed notice");
        let apply = parse(&local);
        assert!(
            apply.validate().is_ok()
                && apply.allowed_in("setup")
                && apply.allowed_in("desktop_link")
        );
        for (field, value) in [
            ("linked", json!(false)),
            ("input", json!("")),
            ("inbox_consent", json!(false)),
            ("router", json!("127.0.0.1:9")),
            ("additional", json!([local["contact"]])),
        ] {
            let mut invalid = local.clone();
            invalid[field] = value;
            assert!(parse(&invalid).validate().is_err(), "{field}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn review_inbox_group_returns_only_selected_contacts_and_cannot_approve() {
        use wbg_overlay::HopKeyPair;
        use wbg_vault::vault::device_link::{chat::Handoff, history::feed::Route};
        let original = tempfile::tempdir().unwrap();
        let mobile = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let (phone, device) = linked(&owner, &alice, mobile.path());
        let ids = (0..4)
            .map(|_| conversation_with(&owner, &alice, &IdentityKeyPair::generate().unwrap()))
            .collect::<Vec<_>>();
        let route = Route {
            relay: HopKeyPair::generate().unwrap().public_key(),
            owner: HopKeyPair::generate().unwrap().public_key(),
        };
        let now = unix_ms() / 1000;
        let code = phone.request_shared_histories(now).unwrap();
        let names = ids.iter().map(String::as_str).collect::<Vec<_>>();
        let packet = owner
            .share_linked_histories(&alice, &device, &code, (&names, route), now, |to, data| {
                Envelopes.seal(to, data)
            })
            .unwrap();
        crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(packet).unwrap())
            .unwrap();
        let contacts = ids[..3]
            .iter()
            .map(|s| AccountId::from_wbg0_string(s).unwrap())
            .collect::<Vec<_>>();
        phone
            .request_shared_inboxes(&contacts, route.relay, InboxDuration::OneDay, now)
            .unwrap();
        for id in contacts {
            let (hop, sealed) = phone
                .route_inbox_proposal(id, route.relay, InboxProposal::Initial, now, &Envelopes)
                .unwrap();
            let msg = Envelopes.open(&alice, &sealed).unwrap();
            owner
                .receive_inbox_proposal(&alice, hop, &[route.relay], &msg, now)
                .unwrap();
        }
        let mut req: Request = serde_json::from_value(json!({
            "action":"review_inbox","linked":false,"consent":true,"inbox_consent":true,
            "passphrase":"fixture","device":"","router":"127.0.0.1:9",
            "account":alice.account_id().to_wbg0_string(),"contact":ids[2],
            "additional":[ids[3],ids[0]],
        }))
        .unwrap();
        assert!(req.validate().is_ok());
        let review_device =
            |key, route, at| owner.review_device_inbox_requests(&alice, &key, route, at);
        let device_rows = review_device(device, route, now).unwrap();
        let mut expected = ids[..3].to_vec();
        expected.sort();
        assert_eq!(device_rows.len(), expected.len());
        for ((id, item), expected_id) in device_rows.into_iter().zip(expected) {
            assert_eq!(id, expected_id);
            assert_eq!(
                inbox_offer(item, Some(&id)),
                json!({
                    "contact":id, "device":hex::encode(device), "own_device":true,
                    "renewal":false, "duration":"one_day", "setup_until":now+900
                })
            );
        }
        assert!(review_device([9; 32], route, now).is_err());
        assert!(
            review_device(
                device,
                Route {
                    relay: [9; 32],
                    ..route
                },
                now
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            review_device(
                device,
                Route {
                    owner: [9; 32],
                    ..route
                },
                now
            )
            .unwrap()
            .is_empty()
        );
        assert!(review_device(device, route, now + 900).unwrap().is_empty());
        let result = req.review_inboxes(&owner, &alice, route, now).unwrap();
        let offers = result["offers"].as_array().unwrap();
        assert_eq!(offers.len(), 2);
        for (row, id) in offers.iter().zip([&ids[2], &ids[0]]) {
            assert_eq!(
                row,
                &json!({"contact":id,"device":hex::encode(device),"own_device":true,
                "renewal":false,"duration":"one_day","setup_until":now+900})
            );
        }
        assert_eq!(
            req.review_inboxes(&owner, &alice, route, now).unwrap(),
            result
        );
        assert_eq!(
            req.review_inboxes(&owner, &alice, route, now + 900)
                .unwrap(),
            json!({"offers":[]})
        );
        // The fourth contact opts into sharing. Enrolling another device
        // makes only that proposal stale, in both owner review modes.
        let sharing = InboxDuration::OneDayWithReplies;
        let chat = AccountId::from_wbg0_string(&ids[3]).unwrap();
        let request =
            |action, at| phone.device_text(Endpoint::Linked, chat, action, at, &Envelopes);
        let route_request =
            |kind, at| phone.route_inbox_proposal(chat, route.relay, kind, at, &Envelopes);
        let deliver = |kind, at| {
            let (hop, wire) = route_request(kind, at).unwrap();
            let msg = Envelopes.open(&alice, &wire).unwrap();
            owner
                .receive_inbox_proposal(&alice, hop, &[route.relay], &msg, at)
                .unwrap();
        };
        let initial = Action::RequestInbox(route.relay, sharing);
        request(initial, now).unwrap();
        deliver(InboxProposal::Initial, now);
        let second = tempfile::tempdir().unwrap();
        let (_, tablet) = linked(&owner, &alice, second.path());
        assert!(review_device(tablet, route, now).unwrap().is_empty());
        let tablet_access = owner.device_history_access(&tablet).unwrap();
        assert!(!tablet_access.paused && tablet_access.contacts.is_empty());
        let mut compare: Request = serde_json::from_value(json!({
            "action":"review_chat_approvals_inbox","linked":false,"consent":true,"inbox_consent":true,
            "passphrase":"fixture","device":"","account":alice.account_id().to_wbg0_string(),"contact":ids[2],
        })).unwrap();
        assert!(compare.validate().is_ok());
        let only_inbox = compare
            .review_chat_approvals(&owner, &[0; 32], now)
            .unwrap();
        assert!(only_inbox.get("contact_qr").is_none());
        assert!(
            only_inbox["devices"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row.get("history").is_none())
        );
        compare.history_consent = Some(true);
        assert!(compare.validate().is_ok());
        assert_eq!(
            compare
                .review_chat_approvals(&owner, &[0; 32], now)
                .unwrap(),
            json!({
                "contact_qr":super::super::device_link::qr(&format!("WBG-INBOX-CONTACT-1:{}", ids[2])).unwrap(),
                "contact":ids[2],"devices":[
                    {"device":hex::encode(device),"paused":false,"approval":null,
                     "history":{"shared":true,"sync_requested":false}},
                    {"device":hex::encode(tablet),"paused":false,"approval":null,
                     "history":{"shared":false,"sync_requested":false}}
                ]
            })
        );
        // Export only the selected public IDs, in the order on screen.
        compare.additional = vec![ids[0].clone(), ids[3].clone(), ids[1].clone()];
        assert!(compare.validate().is_err());
        compare.device = hex::encode(tablet);
        assert!(compare.allowed_in("phone_owner") && compare.allowed_in("desktop_account"));
        assert!(!compare.allowed_in("setup"));
        assert_eq!(compare.validate().unwrap(), tablet);
        assert!(
            compare
                .review_chat_approvals(&owner, &[0; 32], now)
                .is_err()
        );
        let group = compare.review_chat_approvals(&owner, &tablet, now).unwrap();
        assert_eq!(group["devices"].as_array().unwrap().len(), 1);
        assert_eq!(group["devices"][0]["device"], hex::encode(tablet));
        let ordered = [&ids[2], &ids[0], &ids[3], &ids[1]];
        assert_eq!(group["contact_ids"], json!(ordered));
        assert_eq!(group["device"], hex::encode(tablet));
        let code = format!(
            "WBG-INBOX-CONTACTS-1:{},{},{},{}",
            ids[2], ids[0], ids[3], ids[1]
        );
        assert_eq!(
            group["contact_qr"],
            json!(super::super::device_link::qr(&code).unwrap())
        );
        compare.additional.push(
            IdentityKeyPair::generate()
                .unwrap()
                .account_id()
                .to_wbg0_string(),
        );
        assert!(compare.validate().is_err());
        compare.additional = vec![ids[2].clone()];
        assert!(compare.validate().is_err());
        compare.additional = vec![compare.account.clone()];
        assert!(compare.validate().is_err());
        compare.additional = vec![ids[0].clone()];
        compare.history_consent = None;
        assert!(compare.validate().is_err());
        compare.history_consent = Some(true);
        assert!(compare.review_chat_approvals(&owner, &tablet, now).is_ok());
        let mixed = req.review_inboxes(&owner, &alice, route, now).unwrap();
        let selected = mixed["offers"].as_array().unwrap();
        assert_eq!(selected.len(), 3);
        for row in selected {
            assert_eq!(
                row.get("previous_device_list").is_some(),
                row["contact"] == ids[3]
            );
        }
        let by_device = review_device(device, route, now).unwrap();
        assert_eq!(by_device.len(), 4);
        for (id, item) in by_device {
            assert_eq!(item.previous_device_list, id == ids[3]);
        }
        let grant = |kind, at| {
            owner.approve_received_proposal(
                &alice,
                &device,
                chat,
                (route, sharing, kind, Some(at + 900)),
                at,
                &Envelopes,
            )
        };
        assert!(grant(InboxProposal::Initial, now).is_err());
        let refresh = || {
            let code = phone.request_linked_history(now).unwrap();
            let page = crate::device_history::export(&owner, &alice, &device, &code, &[]).unwrap();
            crate::device_history::import(&phone, &page).unwrap();
        };
        refresh();
        assert!(request(initial, now).is_err());
        assert!(route_request(InboxProposal::Initial, now).is_err());
        // A fresh renewal can replace missed setup. A subsequent change
        // blocks retry without deleting the pending confirmation keys.
        let renew = Action::RenewInbox(route.relay, sharing);
        request(renew, now + 1).unwrap();
        let reminder = |at| {
            phone
                .pending_inbox_renewals(at)
                .unwrap()
                .into_iter()
                .find(|r| r.contact == ids[3])
                .unwrap()
                .setup
                .unwrap()
        };
        let setup = reminder(now + 1);
        assert!(setup.duration == sharing && !setup.needs_reapproval);
        assert_eq!(setup.approve_by, i64::try_from(now + 901).unwrap());
        deliver(InboxProposal::Renewal, now + 1);
        grant(InboxProposal::Renewal, now + 1).unwrap();
        let mut find = json!({
            "action":"review_approvals_inbox","linked":false,"consent":true,"inbox_consent":true,
            "passphrase":"fixture","device":hex::encode(device),"account":compare.account,
            "find_contacts":[ids[3]]
        });
        let search: Request = serde_json::from_value(find.clone()).unwrap();
        assert_eq!(search.validate().unwrap(), device);
        assert!(search.allowed_in("desktop_account") && search.allowed_in("phone_owner"));
        assert!(!search.allowed_in("desktop_link") && !search.allowed_in("setup"));
        assert_eq!(
            search.approved_search(&owner, &device, now + 1).unwrap(),
            json!({"device":hex::encode(device),"contact_ids":[ids[3]],
                "search_qr":super::super::device_link::qr(&format!("WBG-FIND-CONTACTS-1:{}",ids[3])).unwrap()})
        );
        assert!(search.approved_search(&owner, &tablet, now + 1).is_err());
        assert!(
            search
                .approved_search(&owner, &device, now + 86402)
                .is_err()
        );
        find["find_contacts"] = json!([ids[3], ids[0]]);
        let mixed: Request = serde_json::from_value(find.clone()).unwrap();
        assert!(mixed.validate().is_ok());
        assert!(mixed.approved_search(&owner, &device, now + 1).is_err());
        for bad in [
            json!([]),
            json!([ids[0], ids[0]]),
            json!([compare.account]),
            json!(["invalid"]),
            json!([ids[0], ids[1], ids[2], ids[3], ids[0]]),
            Value::Null,
        ] {
            find["find_contacts"] = bad;
            assert!(
                Request::parse(&serde_json::to_vec(&find).unwrap())
                    .and_then(|r| r.validate())
                    .is_err()
            );
        }
        compare.find_contacts = Some(vec![ids[3].clone()]);
        assert!(compare.validate().is_err());
        compare.find_contacts = None;
        owner.revoke_device_link(&alice, &tablet).unwrap();
        assert!(compare.review_chat_approvals(&owner, &tablet, now).is_err());
        compare.device = hex::encode(device);
        // The approved inbox can be first or last, even on the only
        // remaining device. No QR, unrelated approvals or routing data.
        for (first, other) in [(2, 3), (3, 2)] {
            compare.contact = ids[first].clone();
            compare.additional = vec![ids[other].clone()];
            assert_eq!(
                compare
                    .review_chat_approvals(&owner, &device, now + 1)
                    .unwrap(),
                json!({
                    "device":hex::encode(device), "contact":ids[first],
                    "contact_ids":[ids[first],ids[other]], "already_approved":[ids[3]]
                })
            );
        }
        compare.contact = ids[2].clone();
        compare.additional = vec![ids[0].clone()];
        let fresh = compare
            .review_chat_approvals(&owner, &device, now + 1)
            .unwrap();
        assert!(fresh.get("contact_qr").is_some() && fresh.get("already_approved").is_none());
        owner
            .approve_received_proposal(
                &alice,
                &device,
                AccountId::from_wbg0_string(&ids[0]).unwrap(),
                (
                    route,
                    InboxDuration::OneDay,
                    InboxProposal::Initial,
                    Some(now + 900),
                ),
                now + 1,
                &Envelopes,
            )
            .unwrap();
        assert_eq!(
            mixed.approved_search(&owner, &device, now + 1).unwrap(),
            json!({"device":hex::encode(device),"contact_ids":[ids[3],ids[0]],
                "search_qr":super::super::device_link::qr(&format!("WBG-FIND-CONTACTS-1:{},{}", ids[3], ids[0])).unwrap()})
        );
        refresh();
        assert!(request(renew, now + 2).is_err());
        assert!(
            request(
                Action::RetryRenewalInbox(route.relay, sharing, now + 901),
                now + 2
            )
            .is_err()
        );
        assert!(route_request(InboxProposal::Renewal, now + 2).is_err());
        assert!(reminder(now + 2).needs_reapproval);
        assert!(
            phone
                .inbox_renewal_tunnel(chat, route.relay, now + 2)
                .is_ok()
        );
        req.additional.push(ids[1].clone());
        assert!(req.validate().is_ok());
        req.additional.push(
            IdentityKeyPair::generate()
                .unwrap()
                .account_id()
                .to_wbg0_string(),
        );
        assert!(req.validate().is_err());
        req.additional.truncate(1);
        req.device = hex::encode(device);
        req.inbox_duration = Some(InboxDuration::OneDay);
        req.reviewed_until = Some(now + 900);
        for op in [
            Operation::ForwardRequestInbox,
            Operation::ForwardRenewalInbox,
            Operation::AcceptRequestInbox,
            Operation::AcceptReceivedInbox,
        ] {
            req.action = op;
            assert!(req.validate().is_err());
        }
        req.additional.clear();
        assert!(req.validate().is_ok());
        req.start_after_missed_setup = true;
        assert!(req.validate().is_ok());
        req.action = Operation::AcceptRequestInbox;
        assert!(req.validate().is_err());
        req.action = Operation::AcceptReceivedInbox;
        req.reviewed_until = None;
        assert!(req.validate().is_err());
        assert!(review_device(tablet, route, now).is_err());
        // All four grants belong to the phone.
        let mut shared = ids.clone();
        shared.sort();
        let access = owner.device_history_access(&device).unwrap();
        assert!(!access.paused);
        assert_eq!(access.contacts, shared);
        assert!(owner.device_history_access(&tablet).is_err());
        assert!(owner.device_history_access(&[9; 32]).is_err());
        let removed = shared.remove(1);
        owner
            .stop_history_sharing(&alice, &device, &removed)
            .unwrap();
        let remaining = owner.device_history_access(&device).unwrap();
        assert_eq!(remaining.contacts, shared);
        owner.revoke_device_link(&alice, &device).unwrap();
        assert!(mixed.approved_search(&owner, &device, now + 2).is_err());
        assert!(owner.device_history_access(&device).is_err());
        assert!(review_device(device, route, now).is_err());
    }

    #[test]
    fn recovery_and_setup_retry_require_explicit_desktop_consent() {
        let owner = IdentityKeyPair::generate().unwrap();
        let peer = IdentityKeyPair::generate().unwrap();
        let body = json!({
            "action":"recover_inbox", "linked":false, "consent":true, "inbox_consent":true,
            "passphrase":"fixture", "device":hex::encode([42;32]), "router":"127.0.0.1:9",
            "account":owner.account_id().to_wbg0_string(), "contact":peer.account_id().to_wbg0_string(),
        });
        for action in [
            "recover_inbox",
            "retry_setup_inbox",
            "retry_confirmation_inbox",
        ] {
            let mut selected = body.clone();
            selected["action"] = json!(action);
            check_desktop_consent(&selected);
            assert!(
                !Request::parse(&serde_json::to_vec(&selected).unwrap())
                    .unwrap()
                    .allowed_in("phone_owner")
            );
            for confirmation in [false, true] {
                selected["reviewed_retry"] = json!({
                    "issued":100, "attempt_until":160, "confirmation":confirmation,
                });
                let req = Request::parse(&serde_json::to_vec(&selected).unwrap()).unwrap();
                assert_eq!(req.allowed_in("phone_owner"), action != "recover_inbox");
                assert_eq!(
                    req.validate().is_ok(),
                    action
                        == if confirmation {
                            "retry_confirmation_inbox"
                        } else {
                            "retry_setup_inbox"
                        }
                );
            }
        }
    }

    fn check_desktop_consent(body: &Value) {
        let request = Request::parse(&serde_json::to_vec(body).unwrap()).unwrap();
        assert_eq!(request.validate().unwrap(), [42; 32]);
        assert!(request.allowed_in("desktop_account"));
        for mode in ["account", "linked", "desktop_link", "setup"] {
            assert!(!request.allowed_in(mode));
        }
        for (name, value) in [
            ("linked", json!(true)),
            ("consent", json!(false)),
            ("inbox_consent", json!(false)),
            ("input", json!("unexpected")),
            ("history_consent", json!(true)),
            ("extended_sync", json!(true)),
            ("wait_for_changes", json!(true)),
            ("read_new_if_single", json!(true)),
            ("read_linked_replies_if_single", json!(true)),
            ("read_activity_if_single", json!(true)),
            ("read_oldest_activity", json!(true)),
            ("summary_only", json!(true)),
            ("receive_after_renewal", json!(true)),
            ("inbox_duration", json!("one_day")),
            ("router", json!("")),
        ] {
            let mut changed = body.clone();
            changed[name] = value;
            assert!(
                Request::parse(&serde_json::to_vec(&changed).unwrap())
                    .unwrap()
                    .validate()
                    .is_err(),
                "unexpectedly allowed {name}"
            );
        }
    }

    #[test]
    fn mobile_device_text_requires_consent_and_preserves_existing_network_policy() {
        let root = tempfile::tempdir().unwrap();
        let original = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let dir = root.path().join("device-link");
        std::fs::create_dir(&dir).unwrap();
        let (link, device) = linked(&owner, &alice, &dir);
        drop(link);
        let settings = root.path().join(NETWORK_PREFERENCES_FILENAME);
        let mut request: Request = serde_json::from_value(json!({
            "action":"set_offline","linked":true,"consent":false,
            "account":alice.account_id().to_wbg0_string(),"device":hex::encode(device),
            "passphrase":"wrong"
        }))
        .unwrap();
        assert!(request.validate().is_err());
        request.consent = true;
        assert!(linked_action(root.path(), &request, request.validate().unwrap(), false).is_err());
        request.passphrase = "separate fixture".into();
        assert!(linked_action(root.path(), &request, [0; 32], false).is_err());
        assert!(!settings.exists());
        let saved = br#"{"mode":"relay_only","strict":true}"#;
        crate::config::write_atomic_0600(&settings, saved).unwrap();
        assert!(linked_action(root.path(), &request, device, false).is_err());
        assert_eq!(std::fs::read(&settings).unwrap(), saved);
        std::fs::remove_file(&settings).unwrap();
        assert_eq!(
            linked_action(root.path(), &request, device, false).unwrap()["restart"],
            true
        );
        let result: Value = serde_json::from_slice(&std::fs::read(&settings).unwrap()).unwrap();
        assert_eq!(result, json!({"mode":"offline","strict":false}));
        assert!(request.allowed_in("setup"));
        assert!(!request.allowed_in("linked"));
        request.action = Operation::SetPhoneOnly;
        assert!(request.allowed_in("linked"));
        for mode in ["setup", "account", "desktop_link", "desktop_account"] {
            assert!(!request.allowed_in(mode));
        }
        request.consent = false;
        assert!(request.validate().is_err());
        request.consent = true;
        request.contact = IdentityKeyPair::generate()
            .unwrap()
            .account_id()
            .to_wbg0_string();
        assert!(request.validate().is_err());
        request.contact.clear();
        request.passphrase = "wrong".into();
        let change = |r: &Request| linked_action(root.path(), r, r.validate().unwrap(), true);
        assert!(change(&request).is_err());
        request.passphrase = "separate fixture".into();
        assert!(linked_action(root.path(), &request, device, false).is_err());
        let pins = root.path().join(crate::config::SAVED_RELAYS_FILENAME);
        let pin = format!("127.0.0.1:48021#{}", "ab".repeat(32));
        crate::config::write_atomic_0600(&pins, &serde_json::to_vec(&[&pin]).unwrap()).unwrap();
        assert_eq!(
            crate::config::read_saved_relays(root.path()).unwrap(),
            [pin]
        );
        assert!(change(&request).is_err());
        std::fs::remove_file(&pins).unwrap();
        let restricted = root.path().join(crate::mesh_access::REQUIRED);
        std::fs::write(&restricted, b"").unwrap();
        assert!(change(&request).is_err());
        std::fs::remove_file(&restricted).unwrap();
        let offline = std::fs::read(&settings).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&offline).unwrap(), result);
        for other in [
            saved.as_slice(),
            br#"{"mode":"offline","strict":true}"#,
            b"{",
        ] {
            crate::config::write_atomic_0600(&settings, other).unwrap();
            assert!(change(&request).is_err());
            assert_eq!(std::fs::read(&settings).unwrap(), other);
        }
        crate::config::write_atomic_0600(&settings, &offline).unwrap();
        assert_eq!(change(&request).unwrap()["restart"], true);
        assert_eq!(
            serde_json::from_slice::<Value>(&std::fs::read(&settings).unwrap()).unwrap(),
            json!({"mode":"automatic","strict":false})
        );
        assert!(open_link(root.path(), &request, device).is_ok());
        assert!(!root.path().join("vault.db").exists());
    }

    #[tokio::test]
    async fn mobile_device_text_history_requires_its_own_consent_contact_and_pin() {
        use wbg_overlay::{HopKeyPair, RouteHop};
        use wbg_vault::vault::device_link::{chat::Handoff, history::feed::Route};
        let original = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let contact = conversation_with(&owner, &alice, &bob);
        // Leave exactly one older text outside the private result. The
        // linked screen can offer local paging without fetching that text.
        let mut row = owner
            .get_message(&format!("{contact}-first"))
            .unwrap()
            .unwrap();
        for n in 0..49 {
            row.message_id = format!("extra-{n}");
            row.created_at_ms = 10 + n;
            row.body = format!("extra {n}");
            assert!(owner.put_message(&row).unwrap());
        }
        let dir = root.path().join("device-link");
        std::fs::create_dir(&dir).unwrap();
        let (phone, device) = linked(&owner, &alice, &dir);
        let route = Route {
            relay: HopKeyPair::generate().unwrap().public_key(),
            owner: HopKeyPair::generate().unwrap().public_key(),
        };
        let spec = RouteHop::new("127.0.0.1:48021", route.relay).to_peer_spec();
        let now = unix_ms() / 1000;
        let code = phone.request_linked_catchup(None, now).unwrap();
        let make = || {
            serde_json::from_value::<Request>(json!({
                "action":"share_history","account":alice.account_id().to_wbg0_string(),
                "device":hex::encode(device),"linked":false,"passphrase":"fixture",
                "contact":contact,"input":code,"consent":true,"router":spec,
            }))
            .unwrap()
        };
        let mut req = make();
        assert!(req.validate().is_err());
        req.inbox_consent = true;
        assert!(req.validate().is_err());
        req.history_consent = Some(true);
        assert!(req.validate().is_err());
        req.inbox_consent = false;
        assert_eq!(req.validate().unwrap(), device);
        assert!(req.allowed_in("desktop_account"));
        assert!(req.allowed_in("phone_owner"));
        req.additional.push(
            IdentityKeyPair::generate()
                .unwrap()
                .account_id()
                .to_wbg0_string(),
        );
        assert!(req.validate().is_ok());
        assert!(req.allowed_in("phone_owner"));
        // A single-chat request cannot become a group grant by adding
        // contacts to the form, even if both chats are verified.
        let second = conversation_with(&owner, &alice, &IdentityKeyPair::generate().unwrap());
        assert!(
            owner
                .share_linked_histories(
                    &alice,
                    &device,
                    &code,
                    (&[&contact, &second], route),
                    now,
                    |to, bytes| Envelopes.seal(to, bytes),
                )
                .is_err()
        );
        assert!(
            owner
                .device_history_access(&device)
                .unwrap()
                .contacts
                .is_empty()
        );
        req.history_consent = None;
        assert!(!req.allowed_in("phone_owner"));
        req.history_consent = Some(true);
        req.additional.clear();
        assert!(!req.allowed_in("account") && !req.allowed_in("setup"));
        let mut review = make();
        review.action = Operation::ReviewHistory;
        review.input.clear();
        review.device.clear();
        review.router.clear();
        assert!(review.validate().is_err());
        review.history_consent = Some(true);
        assert_eq!(review.validate().unwrap(), [0; 32]);
        assert!(review.allowed_in("desktop_account") && !review.allowed_in("setup"));
        assert!(review.allowed_in("phone_owner"));
        review.linked = true;
        assert!(review.validate().is_err());
        review.linked = false;
        review.router = spec.clone();
        assert!(review.validate().is_err());
        review.router.clear();
        review.device = hex::encode(device);
        assert!(review.validate().is_err());
        review.action = Operation::ReviewDeviceHistory;
        assert!(review.validate().is_err());
        assert!(!review.allowed_in("phone_owner"));
        review.contact.clear();
        assert_eq!(review.validate().unwrap(), device);
        assert!(review.allowed_in("desktop_account"));
        assert!(review.allowed_in("phone_owner"));
        assert!(!review.allowed_in("desktop_link") && !review.allowed_in("setup"));
        review.linked = true;
        assert!(review.validate().is_err());
        assert!(!review.allowed_in("phone_owner"));
        review.linked = false;
        review.router = spec.clone();
        assert!(review.validate().is_err());
        assert!(!review.allowed_in("phone_owner"));
        review.router.clear();
        review.additional.push(contact.clone());
        assert!(review.validate().is_err());
        assert!(!review.allowed_in("phone_owner"));
        review.additional.clear();
        review.history_consent = None;
        assert!(review.validate().is_err());
        assert!(!review.allowed_in("phone_owner"));
        let access = owner.device_history_access(&device).unwrap();
        assert!(!access.paused && access.contacts.is_empty());
        let before = owner.history_access(&contact).unwrap();
        assert_eq!(before.len(), 1);
        assert_eq!(before[0].device, device);
        assert!(!before[0].shared && !before[0].paused);
        req.additional.push(req.contact.clone());
        assert!(req.validate().is_err());
        req.additional[0] = IdentityKeyPair::generate()
            .unwrap()
            .account_id()
            .to_wbg0_string();
        assert_eq!(req.validate().unwrap(), device);
        req.history_consent = None;
        assert!(req.validate().is_err());
        req.history_consent = Some(true);
        req.linked = true;
        assert!(req.validate().is_err());
        let first = owner
            .share_linked_history(
                &alice,
                &device,
                &code,
                (&contact, route),
                now,
                |to, bytes| Envelopes.seal(to, bytes),
            )
            .unwrap();
        crate::device_history::import(&phone, &SealedEnvelope::from_wire_bytes(first).unwrap())
            .unwrap();
        assert!(phone.history_sync_configured(&contact).unwrap());
        let access = owner.history_access(&contact).unwrap();
        assert!(access[0].shared && !access[0].paused);
        let other = conversation_with(&owner, &alice, &IdentityKeyPair::generate().unwrap());
        assert!(!owner.history_access(&other).unwrap()[0].shared);
        let sync = || {
            let mut r = make();
            r.action = Operation::SyncHistory;
            r.linked = true;
            r.history_consent = Some(true);
            r.input.clear();
            assert_eq!(r.validate().unwrap(), device);
            assert!(r.allowed_in("setup") && r.allowed_in("desktop_link"));
            assert!(!r.allowed_in("linked") && !r.allowed_in("desktop_account"));
            r
        };
        // Neither mismatch may even bind a socket or update another chat.
        assert!(phone.linked_contacts().unwrap()[0].history_shared);
        let mut batch = sync();
        assert!(!batch.read_new_if_single);
        batch.read_new_if_single = true;
        assert!(batch.validate().is_err());
        batch.additional.push(other.clone());
        assert_eq!(batch.validate().unwrap(), device);
        batch.read_linked_replies_if_single = true;
        assert!(batch.validate().is_err());
        batch.read_new_if_single = false;
        assert_eq!(batch.validate().unwrap(), device);
        batch.read_activity_if_single = true;
        assert!(batch.validate().is_err());
        batch.read_linked_replies_if_single = false;
        assert_eq!(batch.validate().unwrap(), device);
        batch.read_new_if_single = true;
        assert!(batch.validate().is_err());
        batch.read_new_if_single = false;
        batch.additional.clear();
        assert!(batch.validate().is_err());
        batch.read_activity_if_single = false;
        batch.read_linked_replies_if_single = true;
        assert!(batch.validate().is_err());
        batch.read_linked_replies_if_single = false;
        assert!(!batch.extended_sync);
        assert!(!batch.wait_for_changes);
        batch.wait_for_changes = true;
        assert!(batch.validate().is_err());
        batch.extended_sync = true;
        assert_eq!(batch.validate().unwrap(), device);
        for action in [Operation::CheckInbox, Operation::ReceiveInbox] {
            let mut combined = sync();
            combined.action = action;
            combined.inbox_consent = true;
            combined.extended_sync = true;
            assert_eq!(combined.validate().unwrap(), device);
            combined.additional.push(other.clone());
            combined.wait_for_changes = true;
            combined.wait_for_text = action == Operation::ReceiveInbox;
            assert_eq!(combined.validate().unwrap(), device);
            combined.background_consent = true;
            assert!(combined.validate().is_err());
            combined.background_consent = false;
            combined.inbox_consent = false;
            assert!(combined.validate().is_err());
            combined.inbox_consent = true;
            for missing in [None, Some(false)] {
                combined.history_consent = missing;
                assert!(combined.validate().is_err());
            }
        }
        batch.additional.push(contact.clone());
        assert!(batch.validate().is_err());
        batch.additional = (0..4)
            .map(|_| {
                IdentityKeyPair::generate()
                    .unwrap()
                    .account_id()
                    .to_wbg0_string()
            })
            .collect();
        assert!(batch.validate().is_err());
        batch.additional.pop();
        assert_eq!(batch.validate().unwrap(), device);
        batch.inbox_consent = true;
        assert!(batch.validate().is_err());
        batch.inbox_consent = false;
        batch.history_consent = None;
        assert!(batch.validate().is_err());
        batch.history_consent = Some(true);
        assert!(
            linked_inbox(root.path(), &phone, batch, "setup")
                .await
                .is_err()
        );
        let mut wrong = sync();
        wrong.remember_router = true;
        assert_eq!(wrong.validate().unwrap(), device);
        wrong.contact = IdentityKeyPair::generate()
            .unwrap()
            .account_id()
            .to_wbg0_string();
        let view = linked_inbox(root.path(), &phone, wrong, "setup")
            .await
            .unwrap();
        assert_eq!(view["sync"], "unconfigured");
        assert!(view.get("history_router_saved").is_none());
        assert!(phone.history_routers().unwrap().is_empty());
        assert!(view["messages"].as_array().unwrap().is_empty());
        assert_eq!(view["contacts"], json!([]));
        assert!(view.get("older").is_none());
        let mut wrong = sync();
        wrong.router = RouteHop::new("127.0.0.1:48021", [47; 32]).to_peer_spec();
        assert_eq!(
            linked_inbox(root.path(), &phone, wrong, "setup")
                .await
                .unwrap()["sync"],
            "unconfigured"
        );
        let mut wrong = sync();
        wrong.router = RouteHop::new("10.0.2.2:48021", route.relay).to_peer_spec();
        assert!(
            linked_inbox(root.path(), &phone, wrong, "setup")
                .await
                .is_err()
        );
        let address = "127.0.0.1:48021".parse().unwrap();
        phone
            .remember_history_router(&contact, address, route.relay)
            .unwrap();
        let mut forget = sync();
        forget.action = Operation::ForgetRouterHistory;
        assert!(forget.validate().is_err());
        forget.router.clear();
        forget.remember_router = true;
        assert!(forget.validate().is_err());
        forget.remember_router = false;
        assert_eq!(forget.validate().unwrap(), device);
        assert_eq!(
            linked_inbox(root.path(), &phone, forget, "setup")
                .await
                .unwrap()["history_router_forgotten"],
            true
        );
        assert!(phone.history_routers().unwrap().is_empty());
        assert!(phone.history_sync_configured(&contact).unwrap());
        phone
            .remember_history_router(&contact, address, route.relay)
            .unwrap();
        let mut disconnect = sync();
        disconnect.action = Operation::DisconnectHistory;
        assert!(disconnect.validate().is_err());
        disconnect.router.clear();
        assert_eq!(disconnect.validate().unwrap(), device);
        linked_inbox(root.path(), &phone, disconnect, "setup")
            .await
            .unwrap();
        assert!(!phone.linked_contacts().unwrap()[0].history_shared);
        assert!(phone.history_routers().unwrap().is_empty());
        assert!(owner.history_access(&contact).unwrap()[0].shared);
        owner
            .stop_history_sharing(&alice, &device, &contact)
            .unwrap();
        assert!(!owner.history_access(&contact).unwrap()[0].shared);
        let view = linked_inbox(root.path(), &phone, sync(), "setup")
            .await
            .unwrap();
        assert_eq!(view["sync"], "unconfigured");
        assert_eq!(view["older"], true);
        assert_eq!(view["messages"].as_array().unwrap().len(), 50);
        assert_eq!(view["messages"][0]["body"], "outgoing fixture");
        assert_eq!(view["messages"][49]["body"], "extra 48");
        assert_eq!(
            view["contacts"],
            json!([{"contact":contact,"alias":"Pilot"}])
        );
        assert!(view.get("new_positions").is_none());
        row.message_id = "missed-on-phone".into();
        row.created_at_ms = 100;
        row.body = "recovered text".into();
        owner.put_message(&row).unwrap();
        let request = phone.request_linked_catchup(Some(&contact), now).unwrap();
        let envelope =
            crate::device_history::catch_up(&owner, &alice, &device, &request, &contact).unwrap();
        crate::device_history::import(&phone, &envelope).unwrap();
        let display = || saved_chat(&phone, bob.account_id(), json!({})).unwrap();
        let page = display();
        assert_eq!(page["new_positions"], json!([49]));
        assert_eq!(page["messages"][49]["body"], "recovered text");
        assert_eq!(page["unopened"], 0);
        assert!(display().get("new_positions").is_none());
    }

    #[test]
    fn selected_batch_opens_only_one_unread_chat_with_explicit_consent() {
        let original = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let (phone, device) = linked(&owner, &alice, root.path());
        let contacts: Vec<_> = (0..3)
            .map(|_| conversation_with(&owner, &alice, &IdentityKeyPair::generate().unwrap()))
            .collect();
        let import = |id: &str, resume: bool| {
            let code = phone
                .request_linked_catchup(resume.then_some(id), unix_ms() / 1000)
                .unwrap();
            let copy = crate::device_history::catch_up(&owner, &alice, &device, &code, id).unwrap();
            crate::device_history::import(&phone, &copy).unwrap();
        };
        for (i, id) in contacts.iter().enumerate() {
            import(id, false);
            if i == 0 {
                continue;
            }
            let mut msg = owner.get_message(&format!("{id}-first")).unwrap().unwrap();
            msg.message_id = format!("{id}-late");
            msg.body = format!("late {i}");
            msg.created_at_ms = 100;
            owner.put_message(&msg).unwrap();
            import(id, true);
        }
        let (a, b, c) = (&contacts[0], &contacts[1], &contacts[2]);
        let mut req: Request = serde_json::from_value(json!({
            "action":"receive_inbox","linked":true,"consent":true,"inbox_consent":true,
            "passphrase":"fixture","device":hex::encode(device),"router":"127.0.0.1:9",
            "account":alice.account_id().to_wbg0_string(),"contact":a,"additional":[b],
        }))
        .unwrap();
        req.summary_only = true;
        assert!(req.validate().is_err());
        req.additional.clear();
        req.contact = b.clone();
        for action in [
            Operation::CheckInbox,
            Operation::ReceiveInbox,
            Operation::SyncHistory,
        ] {
            req.action = action;
            req.inbox_consent = action != Operation::SyncHistory;
            req.history_consent = (action == Operation::SyncHistory).then_some(true);
            assert_eq!(req.validate().unwrap(), device);
            let view = checked_chat(&phone, &req, json!({})).unwrap();
            assert_eq!(view["summary_only"], true);
            assert_eq!(view["contacts"].as_array().unwrap().len(), 1);
            assert_eq!(view["contacts"][0]["contact"], *b);
            assert_eq!(view["contacts"][0]["unopened"], 1);
            assert_eq!(view["unseen_replies"], json!({(b):0}));
            assert!(view.get("messages").is_none() && view.get("opened").is_none());
            assert_eq!(phone.linked_unopened_counts().unwrap().get(b), Some(&1));
        }
        req.action = Operation::ReceiveInbox;
        req.inbox_consent = true;
        req.history_consent = None;
        req.read_activity_if_single = true;
        assert!(req.validate().is_err());
        req.read_activity_if_single = false;
        req.summary_only = false;
        req.contact = a.clone();
        req.additional.push(b.clone());
        let summary = |req: &Request| selected_summary(&phone, req, json!({"checks":[]})).unwrap();
        assert!(summary(&req).get("opened").is_none());
        req.read_linked_replies_if_single = true;
        assert!(summary(&req).get("opened").is_none());
        assert_eq!(phone.linked_unopened_counts().unwrap().len(), 2);
        req.read_linked_replies_if_single = false;
        req.read_new_if_single = true;
        req.additional.push(c.clone());
        assert_eq!(req.validate().unwrap(), device);
        assert!(summary(&req).get("opened").is_none());
        assert!(phone.open_only_unread_in(b, &[b, c]).is_err());
        assert!(phone.open_only_unread_in(c, &[a, b]).is_err());
        req.read_new_if_single = false;
        req.read_activity_if_single = true;
        assert!(summary(&req).get("opened").is_none());
        assert!(phone.open_only_activity_in(b, &[b, c]).is_err());
        assert!(phone.open_only_activity_in(c, &[a, b]).is_err());
        assert!(phone.open_only_activity_in(b, &[b, b]).is_err());
        assert_eq!(phone.linked_unopened_counts().unwrap().len(), 2);
        req.additional.pop();
        let view = summary(&req);
        req.read_activity_if_single = false;
        req.read_new_if_single = true;
        assert_eq!(view["opened"]["contact"], *b);
        assert_eq!(view["opened"]["new_positions"], json!([2]));
        assert_eq!(view["opened"]["offset"], 0);
        assert_eq!(view["opened"]["older"], false);
        assert_eq!(view["opened"]["messages"][2]["body"], "late 1");
        assert!(!view.to_string().contains("late 2"));
        assert!(
            view["contacts"]
                .as_array()
                .unwrap()
                .iter()
                .all(|entry| entry["unopened"] == 0)
        );
        assert!(summary(&req).get("opened").is_none());
        assert_eq!(phone.linked_unopened_counts().unwrap().get(c), Some(&1));

        // A previous unread text in a still-pending or failed inbox must
        // stay private even if another contact confirmed and received.
        req.action = Operation::FetchInbox;
        req.additional = vec![c.clone()];
        assert!(req.validate().is_err());
        req.receive_after_renewal = true;
        assert_eq!(req.validate().unwrap(), device);
        let collect = |req: &Request, row: Value| {
            renewal_summary(
                &phone,
                req,
                json!({
                    "confirmations":[{"contact":a,"accepted":true,"received":0},row]
                }),
            )
        };
        for outcome in [
            json!({"contact":c,"accepted":false}),
            json!({"contact":c,"accepted":true,"receive_failed":true}),
            json!({"contact":c,"accepted":true}),
            json!({"contact":b,"accepted":true,"received":1}),
        ] {
            let result = collect(&req, outcome);
            assert!(result.get("opened").is_none() && !result.to_string().contains("late 2"));
            assert_eq!(phone.linked_unopened_counts().unwrap().get(c), Some(&1));
        }
        let success = json!({"contact":c,"accepted":true,"received":1});
        req.read_new_if_single = false;
        assert!(collect(&req, success.clone()).get("opened").is_none());
        req.read_new_if_single = true;
        let result = collect(&req, success);
        assert_eq!(result["opened"]["contact"], *c);
        assert_eq!(result["opened"]["messages"][2]["body"], "late 2");
        assert!(phone.linked_unopened_counts().unwrap().is_empty());

        let mut late = owner.get_message(&format!("{b}-first")).unwrap().unwrap();
        late.message_id = format!("{b}-again");
        late.body = "after renewal".into();
        late.created_at_ms = 101;
        owner.put_message(&late).unwrap();
        import(b, true);
        req.contact = b.clone();
        req.additional.clear();
        req.read_new_if_single = false;
        req.read_activity_if_single = true;
        assert_eq!(req.validate().unwrap(), device);
        assert!(
            renewal_summary(&phone, &req, json!({"accepted":false}))
                .get("opened")
                .is_none()
        );
        let result = renewal_summary(&phone, &req, json!({"accepted":true,"received":1}));
        assert_eq!(result["opened"]["contact"], *b);
        assert_eq!(result["opened"]["new_positions"], json!([3]));
        assert_eq!(result["contacts"][0]["unopened"], 0);
        assert!(phone.linked_unopened_counts().unwrap().is_empty());

        // A long absence can put the first missed text behind the latest page.
        req.read_activity_if_single = false;
        req.read_oldest_activity = true;
        assert!(req.validate().is_err());
        req.action = Operation::ReceiveInbox;
        req.receive_after_renewal = false;
        req.summary_only = true;
        assert!(req.validate().is_err());
        req.summary_only = false;
        req.additional.push(c.clone());
        assert!(req.validate().is_err());
        req.additional.clear();
        assert_eq!(req.validate().unwrap(), device);
        for n in 0..51 {
            late.message_id = format!("{b}-missed-{n}");
            late.created_at_ms = 200 + n;
            late.body = format!("missed {n}");
            owner.put_message(&late).unwrap();
        }
        import(b, true);
        let oldest = || checked_chat(&phone, &req, json!({"received":0})).unwrap();
        let first = oldest();
        assert_eq!(first["opened"]["offset"], 50);
        assert_eq!(first["opened"]["older"], false);
        assert_eq!(first["opened"]["messages"][4]["body"], "missed 0");
        assert_eq!(first["contacts"][0]["unopened"], 50);
        assert!(first.get("messages").is_none());
        let next = oldest();
        assert_eq!(next["opened"]["offset"], 0);
        assert_eq!(next["opened"]["older"], true);
        assert_eq!(next["opened"]["messages"][0]["body"], "missed 1");
        assert_eq!(next["contacts"][0]["unopened"], 0);
        let empty = oldest();
        assert!(empty.get("opened").is_none() && empty.get("messages").is_none());

        // A group check can open an older page for the second contact.
        req.contact = a.clone();
        req.additional.push(b.clone());
        req.read_oldest_activity = false;
        req.read_activity_if_single = true;
        assert_eq!(req.validate().unwrap(), device);
        for n in 0..51 {
            late.message_id = format!("{b}-group-{n}");
            late.created_at_ms = 300 + n;
            late.body = format!("group {n}");
            owner.put_message(&late).unwrap();
        }
        import(b, true);
        let group = summary(&req);
        assert_eq!(group["opened"]["contact"], *b);
        assert_eq!(group["opened"]["offset"], 50);
        assert_eq!(group["opened"]["older"], true);
        assert_eq!(group["opened"]["messages"][49]["body"], "group 0");
        assert_eq!(phone.linked_unopened_counts().unwrap().get(b), Some(&50));

        // Reading one named chat must never fall back to another unread
        // chat, even if both were checked and the chosen one is now quiet.
        req.read_activity_for = Some(c.clone());
        assert!(req.validate().is_err());
        req.read_activity_if_single = false;
        assert!(req.validate().is_err());
        req.additional.push(c.clone());
        assert_eq!(req.validate().unwrap(), device);
        assert!(summary(&req).get("opened").is_none());
        let mut other = owner.get_message(&format!("{c}-first")).unwrap().unwrap();
        other.message_id = format!("{c}-chosen");
        other.body = "chosen text".into();
        other.created_at_ms = 400;
        owner.put_message(&other).unwrap();
        import(c, true);
        req.action = Operation::FetchInbox;
        req.receive_after_renewal = true;
        assert_eq!(req.validate().unwrap(), device);
        let failed = renewal_summary(
            &phone,
            &req,
            json!({"confirmations":[
                {"contact":a,"accepted":true,"received":0},
                {"contact":b,"accepted":true,"received":1},
                {"contact":c,"accepted":true,"receive_failed":true}
            ]}),
        );
        assert!(failed.get("opened").is_none());
        assert_eq!(phone.linked_unopened_counts().unwrap().get(c), Some(&1));
        req.action = Operation::SyncHistory;
        req.receive_after_renewal = false;
        req.history_consent = Some(true);
        req.inbox_consent = false;
        assert_eq!(req.validate().unwrap(), device);
        let chosen = summary(&req);
        assert_eq!(chosen["opened"]["contact"], *c);
        assert!(!chosen.to_string().contains("group 1"));
        assert!(summary(&req).get("opened").is_none());
        assert_eq!(phone.linked_unopened_counts().unwrap().get(b), Some(&50));
        req.contact = c.clone();
        req.additional.clear();
        assert!(req.validate().is_err());
    }

    #[cfg(feature = "android-inbox-lab")]
    #[test]
    fn background_selection_only_narrows_an_approved_foreground_group() {
        let ids = (0..4)
            .map(|_| IdentityKeyPair::generate().unwrap().account_id())
            .collect::<Vec<_>>();
        let names = ids.iter().map(|id| id.to_wbg0_string()).collect::<Vec<_>>();
        let mut body = json!({
            "action":"receive_inbox","linked":true,"consent":true,"inbox_consent":true,
            "device":hex::encode([3; 32]),"account":names[0],"passphrase":"fixture",
            "contact":names[1],"additional":[names[2],names[3]],"router":"fixture",
            "background_consent":true
        });
        let parse = |value: &Value| serde_json::from_value::<Request>(value.clone()).unwrap();
        let (foreground, selected) = parse(&body).background_batch().unwrap();
        assert_eq!(foreground, ids[1..]);
        assert_eq!(selected, foreground);
        body["background_contacts"] = Value::Null;
        assert!(serde_json::from_value::<Request>(body.clone()).is_err());
        for denied in [
            json!([]),
            json!([names[0]]),
            json!([names[1], names[1]]),
            json!(["unknown"]),
        ] {
            body["background_contacts"] = denied;
            assert!(parse(&body).validate().is_err());
        }
        body["background_contacts"] = json!([names[3], names[2]]);
        let mut request = parse(&body);
        assert!(request.validate().is_ok());
        let (foreground, selected) = request.background_batch().unwrap();
        assert_eq!(foreground, ids[1..]);
        assert_eq!(selected, ids[2..]);
        assert!(!request.allowed_in("desktop_link"));
        request.action = Operation::CheckInbox;
        assert!(request.validate().is_ok());
        request.background_consent = false;
        assert!(request.validate().is_err());
        request.background_consent = true;
        request.additional.pop();
        assert!(request.validate().is_err());
        request.additional.clear();
        request.background_contacts = Some(vec![names[1].clone()]);
        request.action = Operation::ReplyInbox;
        request.input = "reply".into();
        assert!(request.validate().is_err());
    }

    #[cfg(feature = "android-inbox-lab")]
    #[test]
    fn background_group_requires_every_scheduled_check_and_matching_results() {
        let ids = (0..3)
            .map(|_| IdentityKeyPair::generate().unwrap().account_id())
            .collect::<Vec<_>>();
        let names = ids.iter().map(|id| id.to_wbg0_string()).collect::<Vec<_>>();
        let mut rows = json!([
            {"contact":names[0],"failed":true},
            {"contact":names[1],"received":0},
            {"contact":names[2],"received":1}
        ]);
        for action in [Operation::ReceiveInbox, Operation::CheckInbox] {
            let ready = |checks: &Value, selected: &[AccountId]| {
                background_ready(action, false, &ids, selected, &json!({"checks":checks}))
            };
            assert!(ready(&rows, &ids[1..]));
            assert!(!ready(&rows, &ids));
            let partial = json!({"contact":names[0],"received":0,"confirmed_replies":1,
                "wait_interrupted":true,"pending":true});
            let interrupted = json!([partial, rows[1], rows[2]]);
            assert!(!ready(&interrupted, &ids));
            assert!(ready(&interrupted, &ids[1..]));
            assert!(!background_ready(
                action,
                false,
                &ids[..1],
                &ids[..1],
                &partial
            ));
            assert!(!ready(&json!([rows[1], rows[2]]), &ids[1..]));
            assert!(!ready(&json!([rows[0], rows[1], rows[1]]), &ids[1..]));
            assert!(!ready(&json!([rows[0], rows[2], rows[1]]), &ids[1..]));
            assert!(!ready(&Value::Null, &ids[1..]));
            for bad in [
                json!({"contact":names[2]}),
                json!({"contact":names[2],"failed":true}),
                json!({"contact":names[2],"failed":null,"received":1}),
            ] {
                assert!(!ready(&json!([rows[0], rows[1], bad]), &ids[1..]));
            }
            let single = |view: &Value| background_ready(action, false, &ids[..1], &ids[..1], view);
            assert!(single(&json!({"received":0})));
            assert!(!single(&json!({"failed":true})));
        }
        rows[0] = json!({"contact":names[0],"received":0});
        assert!(background_ready(
            Operation::ReceiveInbox,
            false,
            &ids,
            &ids,
            &json!({"checks":rows})
        ));
    }

    #[cfg(feature = "android-inbox-lab")]
    #[test]
    fn background_after_reply_requires_a_verified_delivery_and_ready_inbox() {
        let ready = |view: Value| background_ready(Operation::ReplyInbox, false, &[], &[], &view);
        let delivered = json!({"delivered":true,"pending":false,"can_reply":true});
        assert!(ready(delivered.clone()));
        for field in ["delivered", "can_reply", "pending"] {
            let mut changed = delivered.clone();
            changed[field] = json!(field == "pending");
            assert!(!ready(changed));
        }
        assert!(!ready(json!({"queued_offline":true,"pending":true})));
        assert!(!background_ready(
            Operation::StageInbox,
            false,
            &[],
            &[],
            &delivered
        ));
    }

    #[cfg(feature = "android-inbox-lab")]
    #[test]
    fn background_after_reviewed_send_requires_all_receipts_for_one_chat() {
        let ids = [IdentityKeyPair::generate().unwrap().account_id()];
        let ready = |view: &Value| background_ready(Operation::CheckInbox, true, &ids, &ids, view);
        let delivered = json!({"received":0, "confirmed_replies":2,
            "pending":false, "can_reply":true, "delivered":true});
        assert!(ready(&delivered));
        assert!(!background_ready(
            Operation::CheckInbox,
            true,
            &ids,
            &[],
            &delivered
        ));
        for (field, value) in [
            ("pending", true.into()),
            ("can_reply", false.into()),
            ("delivered", false.into()),
            ("confirmed_replies", 0.into()),
            ("wait_interrupted", true.into()),
            ("failed", true.into()),
        ] {
            let mut changed = delivered.clone();
            changed[field] = value;
            assert!(!ready(&changed));
        }
        let partial = json!({"received":1, "confirmed_replies":1,
            "pending":true, "can_reply":false, "delivered":false});
        assert!(!ready(&partial));
        assert!(background_ready(
            Operation::CheckInbox,
            false,
            &ids,
            &ids,
            &partial
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn private_missed_setup_requires_the_same_closed_window_for_every_chat() {
        use crate::device_history::tests::linked_at;
        use InboxDuration::{DayWithSetup, OneDay};
        use wbg_vault::vault::device_link::history::feed::Route;
        let original = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let remote = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let peer = vault(remote.path(), &bob);
        conversation_with(&owner, &alice, &bob);
        conversation_with(&peer, &bob, &alice);
        let start = unix_ms() / 1000 - 910;
        let (phone, device) = linked_at(&owner, &alice, root.path(), start);
        let pin = [8; 32];
        let until = start + 900;
        let first = bob.account_id();
        let fresh = || IdentityKeyPair::generate().unwrap().account_id();
        let (second, later, longer) = (fresh(), fresh(), fresh());
        for (id, duration, at) in [
            (first, OneDay, start),
            (second, OneDay, start),
            (longer, DayWithSetup, start),
            (later, OneDay, start + 1),
        ] {
            phone
                .device_text(
                    Endpoint::Linked,
                    id,
                    Action::RequestInbox(pin, duration),
                    at,
                    &Envelopes,
                )
                .unwrap();
        }
        let renew = |other, relay, end, at| {
            phone.prepare_private_renewals(&[first, other], relay, OneDay, end, at, &Envelopes)
        };
        assert!(renew(second, pin, Some(until), until - 1).is_err());
        assert!(renew(second, pin, None, until).is_err());
        assert!(renew(second, [7; 32], Some(until), until).is_err());
        for other in [first, later, longer] {
            assert!(renew(other, pin, Some(until), until + 1).is_err());
        }
        assert!(phone.pending_inbox_renewals(until + 1).unwrap().is_empty());
        let request = || -> Request {
            serde_json::from_value(json!({
                "action":"renew_inbox","linked":true,"consent":true,"inbox_consent":true,
                "account":alice.account_id().to_wbg0_string(),"device":hex::encode(device),
                "contact":first.to_wbg0_string(),"additional":[second.to_wbg0_string()],
                "inbox_duration":"one_day","passphrase":"separate fixture","missed_setup_until":until,
                "router":wbg_overlay::RouteHop::new("127.0.0.1:48021",pin).to_peer_spec()
            })).unwrap()
        };
        let mut mixed = request();
        mixed.reviewed_until = Some(until);
        assert!(mixed.validate().is_err());
        assert_eq!(request().validate().unwrap(), device);
        let result = linked_inbox(root.path(), &phone, request(), "setup")
            .await
            .unwrap();
        let rows = result["requests"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|row| row.get("sent").is_none() && row["code"].is_string())
        );
        let now = unix_ms() / 1000;
        assert!(renew(second, pin, Some(until), now).is_err());
        let code = device_chat::from_code(rows[0]["code"].as_str().unwrap()).unwrap();
        let (_, sealed) = owner
            .forward_inbox_code(
                &alice,
                &device,
                first,
                (code.as_wire_bytes(), pin, OneDay),
                now,
                &Envelopes,
            )
            .unwrap();
        peer.receive_device_sync_on(&bob, &sealed, &[pin], now, &Envelopes)
            .unwrap();
        let route = Route {
            relay: pin,
            owner: [11; 32],
        };
        let offers = peer
            .review_inbox_requests(&bob, alice.account_id(), route, now, &Envelopes)
            .unwrap();
        assert_eq!(offers.len(), 1);
        assert!(offers[0].start_after_missed_setup);
        assert!(peer.due_inbox_texts(now * 1000).unwrap().is_empty());
        assert_eq!(phone.pending_inbox_renewals(now).unwrap().len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn private_group_renewals_are_atomic_and_independently_approved() {
        use crate::device_history::tests::linked_at;
        use crate::device_live::tests::{enqueue_ordinary, ready_for_group_renewal};
        use wbg_vault::vault::device_link::chat::inbox::PendingRenewal;
        use wbg_vault::vault::device_link::history::feed::Route;
        let original = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let root = tempfile::tempdir().unwrap();
        let start = unix_ms() / 1000 - 5;
        let (phone, device) = linked_at(&owner, &alice, root.path(), start);
        let pin = [8; 32];
        let mut ids = Vec::new();
        let mut peers = Vec::new();
        for i in 0..4 {
            let folder = tempfile::tempdir().unwrap();
            let bob = IdentityKeyPair::generate().unwrap();
            let peer = vault(folder.path(), &bob);
            ready_for_group_renewal(
                (&owner, &alice),
                (&peer, &bob),
                &phone,
                device,
                if i == 2 { [9; 32] } else { pin },
                start,
            );
            ids.push(bob.account_id());
            peers.push((peer, bob, folder));
        }
        let Outcome::Live(staged) = phone
            .device_text(
                Endpoint::Linked,
                ids[3],
                Action::Inbox(pin, live::Operation::Stage("keep")),
                start + 1,
                &Envelopes,
            )
            .unwrap()
        else {
            panic!("expected a staged reply");
        };
        assert_eq!(staged.reply_count, 1);
        let request = |other: AccountId| -> Request {
            serde_json::from_value(json!({
                "action":"renew_inbox","linked":true,"consent":true,"inbox_consent":true,
                "account":alice.account_id().to_wbg0_string(),"device":hex::encode(device),
                "contact":ids[0].to_wbg0_string(),"additional":[other.to_wbg0_string()],
                "inbox_duration":"one_day","passphrase":"separate fixture",
                "router":wbg_overlay::RouteHop::new("127.0.0.1:48021",pin).to_peer_spec()
            }))
            .unwrap()
        };
        assert!(request(ids[0]).validate().is_err());
        let mut retry = request(ids[1]);
        retry.reviewed_until = Some(start + 900);
        assert_eq!(retry.validate().unwrap(), device);
        assert!(
            linked_inbox(root.path(), &phone, retry, "setup")
                .await
                .is_err()
        );
        for &other in &ids[2..] {
            let req = request(other);
            assert_eq!(req.validate().unwrap(), device);
            assert!(
                linked_inbox(root.path(), &phone, req, "setup")
                    .await
                    .is_err()
            );
            assert!(
                phone
                    .pending_inbox_renewals(unix_ms() / 1000)
                    .unwrap()
                    .is_empty()
            );
        }
        let view = linked_inbox(root.path(), &phone, request(ids[1]), "setup")
            .await
            .unwrap();
        assert!(
            linked_inbox(root.path(), &phone, request(ids[1]), "setup")
                .await
                .is_err()
        );
        let pending = phone.pending_inbox_renewals(unix_ms() / 1000).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(PendingRenewal::confirmation_groups(&pending).len(), 1);
        #[cfg(feature = "android-inbox-lab")]
        {
            use super::super::device_link::lab_background_inboxes;
            let mut directory = phone.linked_inbox_directory(unix_ms() / 1000).unwrap();
            // Two renewing inboxes, a different pin and an active inbox
            // with a queued draft. Only the last can use this lab review.
            let held = ids[3].to_wbg0_string();
            let at = unix_ms() / 1000;
            let until = phone.pinned_inbox_until(&held, pin, at).unwrap().unwrap();
            let mut staged_view = queue_view(Operation::StageInbox, &staged);
            match_queue_lab_pin(&phone, &held, [7; 32], &mut staged_view);
            assert!(staged_view.get("lab_inbox_until").is_none());
            match_queue_lab_pin(&phone, &held, pin, &mut staged_view);
            assert_eq!(staged_view["lab_inbox_until"], until);
            assert_eq!(
                i64::try_from(until).ok(),
                directory.matching_inbox_until(&held, &pin)
            );
            assert_eq!(phone.pinned_inbox_until(&held, [7; 32], at).unwrap(), None);
            for id in &ids[..3] {
                let other = id.to_wbg0_string();
                assert_eq!(phone.pinned_inbox_until(&other, pin, at).unwrap(), None);
            }
            assert_eq!(
                lab_background_inboxes(&directory, &pending, &pin),
                [held.as_str()]
            );
            assert!(lab_background_inboxes(&directory, &pending, &[7; 32]).is_empty());
            let grant = directory
                .access
                .iter_mut()
                .find(|entry| entry.contact == held)
                .unwrap();
            grant.needs_reapproval = true;
            assert!(lab_background_inboxes(&directory, &pending, &pin).is_empty());
        }
        // Reopen without passing either original code back to the phone.
        // A review cannot create a successor or move either deadline.
        let until = view["requests"][0]["setup"]["approve_by"].as_u64().unwrap();
        drop(phone);
        let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        let recover = |other| {
            let mut req = request(other);
            req.reviewed_until = Some(until);
            req
        };
        let mut stale = recover(ids[1]);
        stale.reviewed_until = Some(until + 1);
        let mut changed = recover(ids[1]);
        changed.inbox_duration = Some(InboxDuration::Preview);
        let mut wrong_pin = recover(ids[1]);
        wrong_pin.router = wbg_overlay::RouteHop::new("127.0.0.1:48021", [9; 32]).to_peer_spec();
        for invalid in [stale, changed, wrong_pin, recover(ids[2]), recover(ids[3])] {
            assert!(
                linked_inbox(root.path(), &phone, invalid, "setup")
                    .await
                    .is_err()
            );
        }
        let recovered = linked_inbox(root.path(), &phone, recover(ids[1]), "setup")
            .await
            .unwrap();
        let rows = recovered["requests"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_ne!(rows[0]["code"], rows[1]["code"]);
        let mut approvals = Vec::new();
        let now = unix_ms() / 1000;
        for i in [1, 0] {
            let row = &rows[i];
            assert_eq!(row["contact"], ids[i].to_wbg0_string());
            let draft = pending
                .iter()
                .find(|p| p.contact == ids[i].to_wbg0_string())
                .unwrap();
            assert_eq!(row["setup"], json!(draft.setup));
            assert_eq!(row["expires_at"], draft.expires_at);
            assert!(row.get("sent").is_none());
            let code = row["code"].as_str().unwrap();
            assert_eq!(
                row["inbox_request_qrs"],
                json!(super::super::device_link::inbox_request_qrs(code).unwrap())
            );
            let packet = device_chat::from_code(code).unwrap();
            let approve = |id| {
                device_chat::account_action(
                    &owner,
                    &alice,
                    id,
                    Command::ApproveInbox(
                        device,
                        packet.as_wire_bytes(),
                        pin,
                        InboxDuration::OneDay,
                    ),
                )
            };
            assert!(approve(ids[1 - i]).is_err());
            let (_, sealed) = owner
                .forward_inbox_code(
                    &alice,
                    &device,
                    ids[i],
                    (packet.as_wire_bytes(), pin, InboxDuration::OneDay),
                    now,
                    &Envelopes,
                )
                .unwrap();
            approvals.push((i, sealed));
        }
        drop(owner);
        let route = Route {
            relay: pin,
            owner: [11; 32],
        };
        for (i, sealed) in approvals {
            let (peer, bob, _) = &peers[i];
            let account = alice.account_id();
            peer.receive_device_sync_on(bob, &sealed, &[pin], now, &Envelopes)
                .unwrap();
            let offers = peer
                .review_inbox_requests(bob, account, route, now, &Envelopes)
                .unwrap();
            assert_eq!(offers.len(), 1);
            assert!(offers[0].renewal && offers[0].duration == InboxDuration::OneDay);
            let accept = Action::AcceptReceivedInbox(
                pin,
                InboxDuration::OneDay,
                Some(offers[0].setup_until),
            );
            let Outcome::Sealed(confirmation) = peer
                .device_text(
                    Endpoint::Peer(bob, device),
                    account,
                    accept,
                    now,
                    &Envelopes,
                )
                .unwrap()
            else {
                panic!()
            };
            let view = inbox_delivery_response(
                Outcome::Sealed(confirmation.clone()),
                peer,
                bob,
                account,
                device,
                pin,
                now,
            )
            .unwrap();
            assert_eq!(view["waiting_until"], now + 60);
            let code = view["code"].as_str().unwrap();
            assert_eq!(
                device_chat::from_code(code).unwrap().as_wire_bytes(),
                confirmation
            );
            let frames = super::super::device_link::inbox_confirmation_qrs(code).unwrap();
            assert_eq!(view["inbox_confirmation_qrs"], json!(frames));
            assert!(view.get("inbox_approval_qrs").is_none());
            let finish = |id| {
                phone.device_text(
                    Endpoint::Linked,
                    id,
                    Action::FinishInbox(&confirmation, pin),
                    now,
                    &Envelopes,
                )
            };
            assert!(finish(ids[1 - i]).is_err());
            finish(ids[i]).unwrap();
            assert!(finish(ids[i]).is_err());
            let remaining = phone.pending_inbox_renewals(now).unwrap();
            assert_eq!(remaining.len(), i);
            // Confirmation installs the new grant. Only authenticated
            // traffic establishes the peer address for a reply.
            let text = ["first renewed", "second renewed"][i];
            enqueue_ordinary(peer, account, ids[i], "dm-123-abcd1234", text, now + 1);
            let at = (now + 1) * 1000;
            let tasks = peer.due_inbox_texts(at).unwrap();
            let host = wbg_overlay::HopKeyPair::generate().unwrap().public_key();
            let packet = peer
                .prepare_inbox_text(bob, host, &tasks[0], at, &Envelopes)
                .unwrap();
            let receive = live::Operation::Receive(packet.wire.as_deref().unwrap());
            let Outcome::Live(delivery) = phone
                .device_text(
                    Endpoint::Linked,
                    ids[i],
                    Action::Inbox(pin, receive),
                    now + 1,
                    &Envelopes,
                )
                .unwrap()
            else {
                panic!()
            };
            assert!(
                delivery
                    .incoming
                    .as_ref()
                    .is_some_and(|message| message.body == text)
            );
            let current = phone.linked_inbox_directory(now + 1).unwrap();
            assert_eq!(
                current.matching_inbox_until(&ids[i].to_wbg0_string(), &pin),
                rows[i]["expires_at"].as_i64()
            );
        }
        // A stop from the second chat cannot close the first renewed inbox.
        let (peer, bob, _) = &peers[1];
        let at = now + 2;
        let owner = alice.account_id();
        let destination = peer
            .inbox_destinations(bob, owner, at)
            .unwrap()
            .pop()
            .unwrap();
        let notice = peer
            .stop_inbox_delivery(bob, owner, &device, &destination.revision, at, &Envelopes)
            .unwrap();
        let view = stopped_inbox_response(notice);
        let code = view["code"].as_str().unwrap();
        let frames = super::super::device_link::inbox_stop_qrs(code).unwrap();
        assert_eq!(view["inbox_stop_qrs"], json!(frames));
        assert_ne!(
            Some(frames),
            super::super::device_link::inbox_confirmation_qrs(code)
        );
        let sealed = device_chat::from_code(code).unwrap();
        let apply = |id| phone.apply_inbox_stop(id, sealed.as_wire_bytes(), at, &Envelopes);
        assert!(apply(ids[0]).is_err());
        apply(ids[1]).unwrap();
        assert!(apply(ids[1]).is_err());
        let current = phone.linked_inbox_directory(at).unwrap();
        assert!(
            current
                .matching_inbox_until(&ids[0].to_wbg0_string(), &pin)
                .is_some()
        );
        assert!(
            current
                .matching_inbox_until(&ids[1].to_wbg0_string(), &pin)
                .is_none()
        );
        assert_eq!(
            stopped_inbox_response(None),
            json!({"delivery_stopped":true})
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_group_renewals_cannot_merge_matching_windows() {
        use crate::device_history::tests::linked_at;
        use crate::device_live::tests::ready_for_group_renewal;
        let original = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let root = tempfile::tempdir().unwrap();
        let start = unix_ms() / 1000 - 5;
        let (phone, device) = linked_at(&owner, &alice, root.path(), start);
        let pin = [8; 32];
        let mut ids = Vec::new();
        for _ in 0..5 {
            let folder = tempfile::tempdir().unwrap();
            let bob = IdentityKeyPair::generate().unwrap();
            let peer = vault(folder.path(), &bob);
            ready_for_group_renewal((&owner, &alice), (&peer, &bob), &phone, device, pin, start);
            ids.push(bob.account_id());
        }
        let duration = InboxDuration::OneDay;
        for group in [&ids[..3], &ids[3..]] {
            phone
                .renew_private_inboxes(group, pin, duration, start + 5, &Envelopes)
                .unwrap();
        }
        let until = start + 905;
        let recover = |selection: &[AccountId], now| {
            phone.recover_private_renewals(selection, pin, duration, until, now, &Envelopes)
        };
        // Both old inboxes have expired. Only the original selection and
        // its signed requests can authorize the remaining four seconds.
        let at = start + 901;
        assert!(recover(&[ids[0], ids[3]], at).is_err());
        assert!(recover(&[ids[0], ids[0]], at).is_err());
        let subset = recover(&[ids[2], ids[0]], at).unwrap();
        assert_eq!(subset.expires_at, start + 5 + 86400);
        assert_eq!(subset.packets.len(), 2);
        assert_eq!(recover(&ids[..3], at).unwrap().packets.len(), 3);
        assert!(recover(&ids[3..], until).is_err());
    }

    #[tokio::test]
    async fn private_renewal_qr_preserves_the_sealed_request_and_deadline() {
        use crate::device_history::tests::{linked_at, personal_vault};
        let (alice, owner) = personal_vault();
        let bob = IdentityKeyPair::generate().unwrap();
        let contact = conversation_with(&owner, &alice, &bob);
        let root = tempfile::tempdir().unwrap();
        let now = unix_ms() / 1000;
        let (phone, device) = linked_at(&owner, &alice, root.path(), now - 5);
        let pin = [8; 32];
        let id = bob.account_id();
        let initial = Action::RequestInbox(pin, InboxDuration::OneDay);
        let Outcome::Sealed(packet) = phone
            .device_text(Endpoint::Linked, id, initial, now - 4, &Envelopes)
            .unwrap()
        else {
            panic!()
        };
        owner
            .authorize_inbox_text(
                &alice,
                &device,
                id,
                (&packet, pin, InboxDuration::OneDay),
                now - 3,
                &Envelopes,
            )
            .unwrap();
        let request = |reviewed: Option<u64>| -> Request {
            serde_json::from_value(json!({
                "action":"renew_inbox","linked":true,"consent":true,"inbox_consent":true,
                "account":alice.account_id().to_wbg0_string(),"device":hex::encode(device),
                "contact":contact,"inbox_duration":"one_day","reviewed_until":reviewed,
                "passphrase":"separate fixture",
                "router":wbg_overlay::RouteHop::new("127.0.0.1:48021", pin).to_peer_spec()
            }))
            .unwrap()
        };
        let mut deadline = None;
        for _ in 0..2 {
            let req = request(deadline);
            assert_eq!(req.validate().unwrap(), device);
            let view = linked_inbox(root.path(), &phone, req, "setup")
                .await
                .unwrap();
            let by = view["renewal"]["setup"]["approve_by"].as_u64().unwrap();
            assert_eq!(*deadline.get_or_insert(by), by);
            assert!(by < view["renewal"]["expires_at"].as_u64().unwrap());
            assert_eq!(view["renewal"]["contact"], contact);
            let code = view["code"].as_str().unwrap();
            let frames = super::super::device_link::inbox_request_qrs(code).unwrap();
            assert_eq!(frames.len(), 4);
            assert_eq!(view["inbox_request_qrs"], json!(frames));
            let packet = device_chat::from_code(code).unwrap();
            let approve = |key| {
                device_chat::account_action(
                    &owner,
                    &alice,
                    id,
                    Command::ApproveInbox(
                        device,
                        packet.as_wire_bytes(),
                        key,
                        InboxDuration::OneDay,
                    ),
                )
            };
            assert!(approve([9; 32]).is_err());
            let grant = inbox_approval_response(approve(pin).unwrap()).unwrap();
            assert_eq!(grant["inbox_approval_qrs"].as_array().unwrap().len(), 4);
            assert!(grant.get("inbox_request_qrs").is_none());
        }
        assert!(
            request(deadline.map(|by| by + 1))
                .change_inbox(&phone, id, pin)
                .is_err()
        );
    }

    #[tokio::test]
    async fn private_inbox_batch_is_atomic_and_codes_are_contact_specific() {
        for saved in [[true, true], [false, false], [true, false], [false, true]] {
            check_private_batch(saved).await;
        }
    }

    async fn check_private_batch(saved: [bool; 2]) {
        use crate::device_history::{export_contacts, import, tests::personal_vault};
        let (alice, owner) = personal_vault();
        let bob = IdentityKeyPair::generate().unwrap();
        let carol = IdentityKeyPair::generate().unwrap();
        let first = conversation_with(&owner, &alice, &bob);
        let second = conversation_with(&owner, &alice, &carol);
        let root = tempfile::tempdir().unwrap();
        let (phone, device) = linked(&owner, &alice, root.path());
        let now = unix_ms() / 1000;
        let entered = saved == [false, false];
        let mixed = saved[0] != saved[1];
        if !entered {
            let transfer = phone.request_linked_history(now).unwrap();
            let names: Vec<_> = [first.as_str(), second.as_str()]
                .into_iter()
                .zip(saved)
                .filter_map(|(id, keep)| keep.then_some(id))
                .collect();
            let copy = export_contacts(&owner, &alice, &device, &transfer, &names).unwrap();
            import(&phone, &copy).unwrap();
        }
        let pin = [8; 32];
        let batch = |additional: &str| -> Request {
            serde_json::from_value(json!({
                "action":"request_inbox","linked":true,"consent":true,"inbox_consent":true,
                "account":alice.account_id().to_wbg0_string(),"device":hex::encode(device),
                "contact":first,"additional":[additional],"inbox_duration":"one_day",
                "new_contact_ids":entered,
                "saved_contact_flags":mixed.then_some(saved),
                "passphrase":"separate fixture",
                "router":wbg_overlay::RouteHop::new("127.0.0.1:48021", pin).to_peer_spec()
            }))
            .unwrap()
        };
        assert!(batch(&first).validate().is_err());
        let mut retry = batch(&second);
        retry.reviewed_until = Some(now + 900);
        assert_eq!(retry.validate().unwrap(), device);
        let missing = IdentityKeyPair::generate()
            .unwrap()
            .account_id()
            .to_wbg0_string();
        let run = |req| linked_inbox(root.path(), &phone, req, "setup");
        assert!(run(retry).await.is_err());
        let mut wrong_source = batch(&second);
        wrong_source.new_contact_ids = !entered;
        if mixed {
            assert!(wrong_source.validate().is_err());
            let mut stale = batch(&second);
            stale.saved_contact_flags = Some(vec![saved[1], saved[0]]);
            assert!(run(stale).await.is_err());
            // The first source matches. A mismatch on the second ID must
            // roll back the first inbox in the same transaction.
            let mut stale_second = batch(&second);
            stale_second.saved_contact_flags = None;
            stale_second.new_contact_ids = !saved[0];
            assert!(run(stale_second).await.is_err());
            for flags in [
                vec![],
                vec![true],
                vec![true, true],
                vec![false, true, false],
            ] {
                let mut malformed = batch(&second);
                malformed.saved_contact_flags = Some(flags);
                assert!(malformed.validate().is_err());
            }
        } else {
            assert!(run(wrong_source).await.is_err());
        }
        if entered || mixed {
            let mut single = batch(&second);
            single.additional.clear();
            assert!(single.validate().is_err());
            let mut sending = batch(&second);
            sending.action = Operation::SendRequestInbox;
            assert!(sending.validate().is_err());
            assert!(
                run(batch(&alice.account_id().to_wbg0_string()))
                    .await
                    .is_err()
            );
        } else {
            assert!(run(batch(&missing)).await.is_err());
        }
        assert!(phone.linked_inbox_contacts(now).unwrap().is_empty());
        let req = batch(&second);
        assert_eq!(req.validate().unwrap(), device);
        let result = run(req).await.unwrap();
        let requests = result["requests"].as_array().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            phone.linked_contacts().unwrap().len(),
            saved.iter().filter(|&&s| s).count()
        );
        if entered {
            assert!(phone.linked_contacts().unwrap().is_empty());
            // The second ID already has a request. Roll back the first one.
            let mut mixed = batch(&second);
            mixed.contact = missing.clone();
            assert!(run(mixed).await.is_err());
            assert!(
                !phone
                    .linked_inbox_contacts(unix_ms() / 1000)
                    .unwrap()
                    .contains(&missing)
            );
        }
        assert_eq!(requests[0]["expires_at"], requests[1]["expires_at"]);
        assert!(run(batch(&second)).await.is_err());
        let until = requests[0]["inbox"]["setup"]["approve_by"]
            .as_u64()
            .unwrap();
        drop(phone);
        let phone = VaultDb::open_existing(root.path(), b"separate fixture").unwrap();
        let run = |req| linked_inbox(root.path(), &phone, req, "setup");
        let reviewed = |id: &str| {
            let mut request = batch(id);
            request.reviewed_until = Some(until);
            request
        };
        let mut stale = reviewed(&second);
        stale.reviewed_until = Some(until + 1);
        assert!(run(stale).await.is_err());
        let mut changed = reviewed(&second);
        changed.inbox_duration = Some(InboxDuration::Preview);
        assert!(run(changed).await.is_err());
        let mut wrong_pin = reviewed(&second);
        wrong_pin.router = wbg_overlay::RouteHop::new("127.0.0.1:48021", [9; 32]).to_peer_spec();
        assert!(run(wrong_pin).await.is_err());
        assert!(run(reviewed(&missing)).await.is_err());
        let resumed = run(reviewed(&second)).await.unwrap();
        let restored = resumed["requests"].as_array().unwrap();
        assert_eq!(restored.len(), 2);
        for (before, after) in requests.iter().zip(restored) {
            assert_eq!(before["inbox"], after["inbox"]);
            assert_eq!(before["expires_at"], after["expires_at"]);
        }
        for (row, peer, wrong) in [(&restored[0], &bob, &carol), (&restored[1], &carol, &bob)] {
            let id = peer.account_id().to_wbg0_string();
            assert_eq!(row["contact"], id);
            assert!(row.get("sent").is_none());
            assert_eq!(row["inbox"]["state"], "waiting");
            assert_eq!(row["inbox_request_qrs"].as_array().unwrap().len(), 4);
            let packet = device_chat::from_code(row["code"].as_str().unwrap()).unwrap();
            let approve = |peer: &IdentityKeyPair| {
                device_chat::account_action(
                    &owner,
                    &alice,
                    peer.account_id(),
                    Command::ApproveInbox(
                        device,
                        packet.as_wire_bytes(),
                        pin,
                        InboxDuration::OneDay,
                    ),
                )
            };
            assert!(approve(wrong).is_err());
            let grant = inbox_approval_response(approve(peer).unwrap()).unwrap();
            assert_eq!(grant["inbox_approval_qrs"].as_array().unwrap().len(), 4);
            assert!(!phone.history_sync_configured(&id).unwrap());
        }
        // An unexpired day of access cannot reopen the approval window.
        let pair = [bob.account_id(), carol.account_id()];
        assert!(
            phone
                .request_private_inbox_batch(
                    if mixed {
                        PrivateInboxContacts::Mixed {
                            contacts: &pair,
                            saved: &saved,
                        }
                    } else if entered {
                        PrivateInboxContacts::Entered(&pair)
                    } else {
                        PrivateInboxContacts::Saved(&pair)
                    },
                    pin,
                    InboxDuration::OneDay,
                    Some(until),
                    until,
                    &Envelopes,
                )
                .is_err()
        );
    }

    #[tokio::test]
    async fn mobile_device_text_inbox_needs_a_confirmed_link_and_a_local_pin() {
        use crate::device_live::ForegroundInbox;
        use wbg_overlay::{HopKeyPair, RouteHop};
        let original = tempfile::tempdir().unwrap();
        let root = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let contact = conversation_with(&owner, &alice, &bob);
        let dir = root.path().join("device-link");
        std::fs::create_dir(&dir).unwrap();
        let (db, device) = linked(&owner, &alice, &dir);
        drop(db);
        let pin = HopKeyPair::generate().unwrap().public_key();
        let router = RouteHop::new("127.0.0.1:48021", pin);
        let mut req: Request = serde_json::from_value(json!({
            "action":"request_inbox","linked":true,"consent":true,
            "device":hex::encode(device),"account":alice.account_id().to_wbg0_string(),
            "contact":contact,"router":router.to_peer_spec(),"passphrase":"separate fixture"
        }))
        .unwrap();
        assert!(req.validate().is_err());
        req.inbox_consent = true;
        req.linked = false;
        assert!(req.validate().is_err());
        req.linked = true;
        req.action = Operation::Request;
        assert!(req.validate().is_err());
        req.action = Operation::ReplyInbox;
        req.input = "🚩".repeat(513);
        assert!(req.validate().is_err());
        req.input.clear();
        req.action = Operation::CheckInbox;
        req.inbox_duration = Some(InboxDuration::OneDay);
        assert!(req.validate().is_err());
        req.inbox_duration = None;
        assert_eq!(req.validate().unwrap(), device);
        assert!(!req.wait_for_text);
        req.wait_for_text = true;
        assert!(req.validate().is_err());
        req.action = Operation::ReceiveInbox;
        assert_eq!(req.validate().unwrap(), device);
        req.background_consent = true;
        assert!(req.validate().is_err());
        req.background_consent = false;
        req.wait_for_setup = true;
        assert!(req.validate().is_err());
        req.wait_for_text = false;
        assert_eq!(req.validate().unwrap(), device);
        req.background_consent = true;
        assert_eq!(req.validate().is_ok(), cfg!(feature = "android-inbox-lab"));
        assert!(!req.allowed_in("desktop_link"));
        req.history_consent = Some(true);
        assert!(req.validate().is_err());
        req.background_consent = false;
        assert!(req.validate().is_err());
        req.history_consent = None;
        req.action = Operation::CheckInbox;
        assert!(req.validate().is_err());
        req.action = Operation::ReceiveInbox;
        req.wait_for_setup = false;
        req.wait_after_reply = true;
        assert!(req.validate().is_err());
        req.action = Operation::ReplyInbox;
        req.input = "hello".to_string();
        assert_eq!(req.validate().unwrap(), device);
        req.background_consent = true;
        assert!(req.validate().is_err());
        req.wait_after_reply = false;
        assert_eq!(req.validate().is_ok(), cfg!(feature = "android-inbox-lab"));
        assert!(req.allowed_in("setup") && !req.allowed_in("desktop_link"));
        assert_eq!(req.batch_contacts().unwrap(), [bob.account_id()]);
        req.additional.push(
            IdentityKeyPair::generate()
                .unwrap()
                .account_id()
                .to_wbg0_string(),
        );
        assert!(req.validate().is_err());
        req.additional.clear();
        req.action = Operation::StageInbox;
        assert!(req.validate().is_err());
        req.wait_after_reply = true;
        req.background_consent = false;
        assert!(req.validate().is_err());
        req.wait_after_reply = false;
        req.input.clear();
        req.action = Operation::CheckInbox;
        req.remember_router = true;
        assert_eq!(req.validate().unwrap(), device);
        req.action = Operation::ReplyInbox;
        req.input = "hello".to_string();
        assert_eq!(req.validate().unwrap(), device);
        req.wait_after_reply = true;
        assert_eq!(req.validate().unwrap(), device);
        req.wait_after_reply = false;
        req.action = Operation::StageInbox;
        assert!(req.validate().is_err());
        req.remember_router = false;
        assert_eq!(req.validate().unwrap(), device);
        assert!(req.allowed_in("setup") && req.allowed_in("desktop_link"));
        assert!(!req.allowed_in("linked"));
        req.linked = false;
        assert!(req.validate().is_err());
        req.linked = true;
        req.inbox_consent = false;
        assert!(req.validate().is_err());
        req.inbox_consent = true;
        req.queue_after = Some(hex::encode([42; 32]));
        assert!(req.validate().is_err());
        req.queue_after = None;
        req.action = Operation::CheckInbox;
        req.input.clear();
        req.remember_router = false;
        req.wait_after_reply = true;
        assert!(req.validate().is_err());
        req.queue_after = Some(hex::encode([42; 32]));
        assert_eq!(req.validate().unwrap(), device);
        req.additional.push(
            IdentityKeyPair::generate()
                .unwrap()
                .account_id()
                .to_wbg0_string(),
        );
        assert!(req.validate().is_err());
        req.additional.clear();
        req.history_consent = Some(true);
        assert!(req.validate().is_err());
        req.history_consent = None;
        req.remember_router = true;
        assert!(req.validate().is_err());
        req.remember_router = false;
        req.background_consent = true;
        assert!(req.validate().is_err());
        req.wait_after_reply = false;
        assert_eq!(req.validate().is_ok(), cfg!(feature = "android-inbox-lab"));
        assert!(req.allowed_in("setup") && !req.allowed_in("desktop_link"));
        req.wait_after_reply = true;
        req.background_consent = false;
        req.action = Operation::ReceiveInbox;
        assert!(req.validate().is_err());
        req.action = Operation::CheckInbox;
        req.queue_after = Some("stale".into());
        assert!(req.validate().is_err());
        req.queue_after = None;
        req.wait_after_reply = false;
        req.background_consent = true;
        assert_eq!(req.validate().is_ok(), cfg!(feature = "android-inbox-lab"));
        req.history_consent = Some(true);
        assert!(req.validate().is_err());
        req.history_consent = None;
        req.action = Operation::RequestInbox;
        assert!(req.validate().is_err());
        req.action = Operation::CheckInbox;
        let other = IdentityKeyPair::generate().unwrap().account_id();
        req.additional = vec![other.to_wbg0_string()];
        assert_eq!(req.validate().is_ok(), cfg!(feature = "android-inbox-lab"));
        req.history_consent = Some(true);
        assert!(req.validate().is_err());
        req.history_consent = None;
        req.action = Operation::ReceiveInbox;
        assert_eq!(req.validate().is_ok(), cfg!(feature = "android-inbox-lab"));
        req.history_consent = Some(true);
        assert!(req.validate().is_err());
        req.history_consent = None;
        req.inbox_consent = false;
        assert!(req.validate().is_err());
        req.inbox_consent = true;
        req.additional.clear();
        assert_eq!(req.validate().is_ok(), cfg!(feature = "android-inbox-lab"));
        req.additional.push(other.to_wbg0_string());
        req.background_consent = false;
        assert!(req.allowed_in("setup") && req.allowed_in("desktop_link"));
        assert!(!req.allowed_in("linked") && !req.allowed_in("desktop_account"));
        req.history_consent = Some(true);
        req.remember_router = true;
        assert_eq!(req.validate().unwrap(), device);
        req.input = "unexpected".into();
        assert!(req.validate().is_err());
        req.input.clear();
        req.inbox_consent = false;
        assert!(req.validate().is_err());
        req.inbox_consent = true;
        req.remember_router = false;
        req.history_consent = None;
        req.action = Operation::CheckInbox;
        req.additional = vec![contact.clone()];
        assert!(req.validate().is_err());
        req.additional = vec![req.account.clone()];
        assert!(req.validate().is_err());
        req.additional = vec![other.to_wbg0_string(); 2];
        assert!(req.validate().is_err());
        req.additional = (0..4)
            .map(|_| {
                IdentityKeyPair::generate()
                    .unwrap()
                    .account_id()
                    .to_wbg0_string()
            })
            .collect();
        assert!(req.validate().is_err());
        req.additional.truncate(3);
        assert_eq!(req.validate().unwrap(), device);
        req.remember_router = true;
        assert_eq!(req.validate().unwrap(), device);
        req.additional[0] = contact.clone();
        assert!(req.validate().is_err());
        req.remember_router = false;
        req.action = Operation::RequestInbox;
        assert!(req.validate().is_err());
        req.additional.clear();
        assert_eq!(req.validate().unwrap(), device);
        req.action = Operation::ReviewQueueInbox;
        assert_eq!(req.validate().unwrap(), device);
        let saved_router = std::mem::take(&mut req.router);
        assert!(req.validate().is_err());
        req.reviewed_until = Some(123);
        assert_eq!(req.validate().unwrap(), device);
        for action in [
            Operation::CheckInbox,
            Operation::ReceiveInbox,
            Operation::ReplyInbox,
        ] {
            req.action = action;
            assert!(req.validate().is_err());
        }
        req.action = Operation::ReviewQueueInbox;
        req.router = saved_router;
        assert!(req.validate().is_err());
        req.reviewed_until = None;
        req.additional.push(other.to_wbg0_string());
        assert!(req.validate().is_err());
        req.additional.clear();
        req.action = Operation::StopSyncedRetryInbox;
        assert!(req.validate().is_err());
        req.queue_after = Some(hex::encode([42; 32]));
        assert_eq!(req.validate().unwrap(), device);
        req.inbox_consent = false;
        assert!(req.validate().is_err());
        req.inbox_consent = true;
        req.action = Operation::ReviewQueueInbox;
        assert!(req.validate().is_err());
        req.action = Operation::RemoveQueuedInbox;
        assert!(req.validate().is_err());
        req.remove_position = Some(8);
        assert!(req.validate().is_err());
        req.remove_position = Some(0);
        assert_eq!(req.validate().unwrap(), device);
        req.inbox_consent = false;
        assert!(req.validate().is_err());
        req.inbox_consent = true;
        req.remove_position = None;
        req.action = Operation::EditQueuedInbox;
        req.input = "correction".into();
        assert!(req.validate().is_err());
        req.edit_position = Some(8);
        assert!(req.validate().is_err());
        req.edit_position = Some(0);
        assert_eq!(req.validate().unwrap(), device);
        req.remove_position = Some(1);
        assert!(req.validate().is_err());
        req.remove_position = None;
        req.input.clear();
        assert!(req.validate().is_err());
        req.edit_position = None;
        req.action = Operation::RenewInbox;
        assert_eq!(req.validate().unwrap(), device);
        req.queue_after = Some("wrong".into());
        assert!(req.validate().is_err());
        req.queue_after = None;
        req.action = Operation::RequestInbox;
        assert!(req.allowed_in("desktop_link"));
        assert!(!req.allowed_in("desktop_account"));
        for action in [
            Operation::ApproveInbox,
            Operation::AcceptInbox,
            Operation::ReplaceInbox,
            Operation::DeliverInbox,
        ] {
            req.action = action;
            req.input = "approval code".into();
            assert!(req.validate().is_err());
            req.linked = false;
            assert_eq!(req.validate().unwrap(), device);
            assert!(req.allowed_in("desktop_account"));
            req.inbox_duration = None;
            assert!(!req.allowed_in("phone_owner"));
            req.inbox_duration = Some(InboxDuration::Preview);
            assert!(req.allowed_in("phone_owner"));
            for mode in ["desktop_link", "setup", "account", "linked"] {
                assert!(!req.allowed_in(mode));
            }
            req.inbox_consent = false;
            assert!(req.validate().is_err());
            req.inbox_consent = true;
            req.linked = true;
        }
        req.input.clear();
        for (action, linked) in [
            (Operation::SendRequestInbox, true),
            (Operation::SendRenewalInbox, true),
            (Operation::ApproveRenewalInbox, false),
            (Operation::ForwardRequestInbox, false),
            (Operation::ForwardRenewalInbox, false),
            (Operation::AcceptRequestInbox, false),
            (Operation::AcceptReceivedInbox, false),
        ] {
            req.action = action;
            req.linked = linked;
            req.inbox_duration = None;
            assert!(req.validate().is_err());
            req.inbox_duration = Some(InboxDuration::OneDay);
            assert_eq!(req.validate().unwrap(), device);
            req.missed_setup_until = Some(900);
            assert!(req.validate().is_err());
            req.additional = vec![other.to_wbg0_string()];
            assert_eq!(
                req.validate().is_ok(),
                action == Operation::SendRenewalInbox
            );
            req.reviewed_until = Some(900);
            assert!(req.validate().is_err());
            req.missed_setup_until = None;
            req.reviewed_until = None;
            assert_eq!(
                req.validate().is_ok(),
                matches!(
                    action,
                    Operation::SendRequestInbox | Operation::SendRenewalInbox
                )
            );
            if matches!(
                action,
                Operation::SendRequestInbox | Operation::SendRenewalInbox
            ) {
                req.reviewed_until = Some(900);
                assert_eq!(req.validate().unwrap(), device);
                req.queue_after = Some(hex::encode([17; 32]));
                assert!(req.validate().is_err());
                req.queue_after = None;
                req.reviewed_until = None;
            }
            if action == Operation::SendRenewalInbox {
                req.queue_after = Some(hex::encode([17; 32]));
                assert!(req.validate().is_err());
                req.queue_after = None;
            }
            req.additional.push(other.to_wbg0_string());
            assert!(req.validate().is_err());
            req.additional.clear();
            assert_eq!(req.allowed_in("setup"), linked);
            assert_eq!(req.allowed_in("desktop_account"), !linked);
            assert_eq!(req.allowed_in("desktop_link"), linked);
            assert!(!req.allowed_in("account") && !req.allowed_in("linked"));
            req.inbox_consent = false;
            assert!(req.validate().is_err());
            req.inbox_consent = true;
            req.history_consent = Some(true);
            assert!(req.validate().is_err());
            req.history_consent = None;
            req.input = "unexpected".into();
            assert!(req.validate().is_err());
            req.input.clear();
            req.linked = !linked;
            assert!(req.validate().is_err());
        }
        req.linked = true;
        req.inbox_duration = None;
        req.action = Operation::FetchInbox;
        assert_eq!(req.validate().unwrap(), device);
        req.additional.push(other.to_wbg0_string());
        assert_eq!(req.validate().unwrap(), device);
        req.additional.push(other.to_wbg0_string());
        assert!(req.validate().is_err());
        req.additional.pop();
        req.history_consent = Some(true);
        assert!(req.validate().is_err());
        req.history_consent = None;
        req.remember_router = true;
        assert!(req.validate().is_err());
        req.receive_after_renewal = true;
        assert_eq!(req.validate().unwrap(), device);
        req.background_consent = true;
        assert!(req.validate().is_err());
        req.background_consent = false;
        req.history_consent = Some(true);
        assert!(req.validate().is_err());
        req.history_consent = None;
        req.remember_router = false;
        req.additional.clear();
        assert_eq!(req.validate().unwrap(), device);
        req.action = Operation::CheckInbox;
        assert!(req.validate().is_err());
        req.action = Operation::FetchInbox;
        req.receive_after_renewal = false;
        assert!(req.allowed_in("setup") && req.allowed_in("desktop_link"));
        assert!(!req.allowed_in("linked") && !req.allowed_in("desktop_account"));
        req.inbox_consent = false;
        assert!(req.validate().is_err());
        req.inbox_consent = true;
        req.input = "unexpected".into();
        assert!(req.validate().is_err());
        req.input.clear();
        req.action = Operation::RequestInbox;
        assert!(linked_action(root.path(), &req, device, true).is_err());
        assert!(open_link(root.path(), &req, [24; 32]).is_err());
        let phone = open_link(root.path(), &req, device).unwrap();
        for addr in [
            "localhost:48021",
            "10.0.2.2:48021",
            "127.0.0.2:48021",
            "[::1]:48021",
        ] {
            assert!(
                network::phone_inbox_router(root.path(), &RouteHop::new(addr, pin).to_peer_spec())
                    .is_err()
            );
        }
        let settings = root.path().join(NETWORK_PREFERENCES_FILENAME);
        for mode in ["offline", "relay_only", "saved_only"] {
            let bytes = serde_json::to_vec(&json!({"mode":mode,"strict":false})).unwrap();
            crate::config::write_atomic_0600(&settings, &bytes).unwrap();
            assert!(network::phone_inbox_router(root.path(), &req.router).is_err());
            assert_eq!(std::fs::read(&settings).unwrap(), bytes);
        }
        std::fs::remove_file(&settings).unwrap();
        let response = linked_inbox(root.path(), &phone, req, "setup")
            .await
            .unwrap();
        let short_window = response["inbox"].clone();
        let packet = device_chat::from_code(response["code"].as_str().unwrap()).unwrap();
        assert_eq!(response["inbox_request_qrs"].as_array().unwrap().len(), 4);
        let approve = |key| {
            owner.authorize_inbox_text(
                &alice,
                &device,
                bob.account_id(),
                (packet.as_wire_bytes(), key, InboxDuration::Preview),
                unix_ms() / 1000,
                &Envelopes,
            )
        };
        assert!(approve([8; 32]).is_err());
        let approval = approve(pin).unwrap();
        let now = unix_ms() / 1000;
        #[cfg(target_os = "linux")]
        {
            use wbg_vault::vault::device_link::history::feed::Route;
            let remote = tempfile::tempdir().unwrap();
            let peer = vault(remote.path(), &bob);
            let owner_id = conversation_with(&peer, &bob, &alice);
            let accepted = peer
                .device_text(
                    Endpoint::Peer(&bob, device),
                    alice.account_id(),
                    Action::AcceptInbox(&approval, pin, InboxDuration::Preview),
                    now,
                    &Envelopes,
                )
                .unwrap();
            assert_eq!(
                inbox_delivery_response(
                    accepted,
                    &peer,
                    &bob,
                    alice.account_id(),
                    device,
                    pin,
                    now
                )
                .unwrap(),
                json!({"accepted":true,"waiting_until":now+60})
            );
            assert_eq!(
                inbox_delivery_response(
                    Outcome::Accepted,
                    &peer,
                    &bob,
                    alice.account_id(),
                    device,
                    pin,
                    now + 60
                )
                .unwrap(),
                json!({"accepted":true})
            );
            let mut review: Request = serde_json::from_value(json!({
                "action":"review_inbox","linked":false,"consent":true,"inbox_consent":true,
                "account":contact,"device":"","passphrase":"fixture","contact":owner_id,
                "router":router.to_peer_spec()
            }))
            .unwrap();
            let route = Route {
                relay: pin,
                owner: [42; 32],
            };
            let check =
                |request: &Request, at| request.review_inboxes(&peer, &bob, route, at).unwrap();
            let destinations = |id: &str, at| {
                let local: Request = serde_json::from_value(json!({
                    "action":"review_destinations_inbox","linked":false,"consent":true,"inbox_consent":true,
                    "account":contact,"device":"","passphrase":"fixture","contact":id
                })).unwrap();
                assert!(local.validate().is_ok());
                local.review_destinations(&peer, &bob, at).unwrap()
            };
            let mut active = destinations(&owner_id, now + 59);
            let revision = active["destinations"][0]
                .as_object_mut()
                .unwrap()
                .remove("revision")
                .unwrap();
            assert_eq!(hex::decode(revision.as_str().unwrap()).unwrap().len(), 32);
            assert_eq!(
                active,
                json!({"destinations":[{
                    "device":hex::encode(device),"expires_at":short_window["expires_at"],"queued":0,"prepared":0
                }]})
            );
            assert_eq!(check(&review, now + 59), json!({"offers":[]}));
            let mut scoped: Request = serde_json::from_value(json!({
                "action":"review_inbox","linked":false,"consent":true,"inbox_consent":true,
                "account":contact,"device":hex::encode(device),"passphrase":"fixture","contact":owner_id,
                "router":router.to_peer_spec(),"check_signal":"setup"
            })).unwrap();
            assert_eq!(scoped.validate().unwrap(), device);
            scoped.passphrase.zeroize();
            assert_eq!(check(&scoped, now + 59), json!({"waiting_until":now+60}));
            scoped.check_signal = Some(InboxSignal::Confirmation);
            assert_eq!(check(&scoped, now + 59), json!({"retries":[]}));
            scoped.check_signal = Some(InboxSignal::Setup);
            assert_eq!(
                scoped
                    .review_signal(&peer, &bob, [8; 32], now + 59)
                    .unwrap(),
                json!({"retries":[]})
            );
            scoped.device = hex::encode([9; 32]);
            assert_eq!(check(&scoped, now + 59), json!({"retries":[]}));
            scoped.device = hex::encode(device);
            let expected = json!({"offers":[],"retries":[{
                "contact":owner_id,"device":hex::encode(device),"expires_at":short_window["expires_at"],
                "review":{"issued":short_window["expires_at"].as_u64().unwrap() - 900,
                "attempt_until":now+60,"confirmation":false}
            }]});
            assert_eq!(check(&review, now + 60), expected);
            assert_eq!(
                check(&scoped, now + 60),
                json!({"retries":expected["retries"]})
            );
            let missed = destinations(&owner_id, now + 60);
            let retry = &missed["destinations"][0]["retry"];
            assert_eq!(retry, &expected["retries"][0]["review"]);
            let selection = serde_json::from_value(retry.clone()).unwrap();
            assert!(
                peer.retry_reviewed_inbox(
                    &bob,
                    alice.account_id(),
                    device,
                    [8; 32],
                    now + 60,
                    selection
                )
                .is_err()
            );
            assert!(
                peer.retry_reviewed_inbox(
                    &bob,
                    alice.account_id(),
                    [9; 32],
                    pin,
                    now + 60,
                    selection
                )
                .is_err()
            );
            review.additional.push(conversation_with(
                &peer,
                &bob,
                &IdentityKeyPair::generate().unwrap(),
            ));
            assert_eq!(
                destinations(&review.additional[0], now + 60),
                json!({"destinations":[]})
            );
            assert_eq!(check(&review, now + 60), expected);
            assert!(peer.due_inbox_texts((now + 60) * 1000).unwrap().is_empty());
            let resend = |at| {
                peer.retry_reviewed_inbox(&bob, alice.account_id(), device, pin, at, selection)
            };
            resend(now + 60).unwrap();
            assert_eq!(check(&scoped, now + 61), json!({"waiting_until":now+120}));
            assert!(
                destinations(&owner_id, now + 61)["destinations"][0]
                    .get("retry")
                    .is_none()
            );
            assert!(resend(now + 120).is_err());
            assert_ne!(
                destinations(&owner_id, now + 120)["destinations"][0]["retry"],
                *retry
            );
        }
        assert_eq!(
            phone.linked_inbox_contacts(now).unwrap(),
            vec![contact.clone()]
        );
        let mut full_day: Request = serde_json::from_value(json!({
            "action":"request_inbox","linked":true,"consent":true,"inbox_consent":true,
            "inbox_duration":"day_with_setup",
            "device":hex::encode(device),"account":alice.account_id().to_wbg0_string(),
            "contact":other.to_wbg0_string(),"passphrase":"separate fixture",
            "router":RouteHop::new("127.0.0.1:48021", [8; 32]).to_peer_spec()
        }))
        .unwrap();
        assert_eq!(full_day.validate().unwrap(), device);
        full_day.reviewed_until = Some(unix_ms() / 1000 + 900);
        assert_eq!(full_day.validate().unwrap(), device);
        assert!(full_day.change_inbox(&phone, other, [8; 32]).is_err());
        full_day.additional.push(contact.clone());
        assert_eq!(full_day.validate().unwrap(), device);
        full_day.action = Operation::RenewInbox;
        assert_eq!(full_day.validate().unwrap(), device);
        full_day.queue_after = Some(hex::encode([1; 32]));
        assert!(full_day.validate().is_err());
        full_day.queue_after = None;
        full_day.action = Operation::SendRequestInbox;
        assert_eq!(full_day.validate().unwrap(), device);
        full_day.additional.clear();
        full_day.action = Operation::SendRenewalInbox;
        assert_eq!(full_day.validate().unwrap(), device);
        assert!(full_day.change_inbox(&phone, other, [8; 32]).is_err());
        full_day.queue_after = Some(hex::encode([1; 32]));
        assert!(full_day.validate().is_err());
        full_day.queue_after = None;
        full_day.action = Operation::RequestInbox;
        full_day.reviewed_until = None;
        let response = linked_inbox(root.path(), &phone, full_day, "setup")
            .await
            .unwrap();
        let retry_request = |duration| {
            phone.device_text(
                Endpoint::Linked,
                other,
                Action::RequestInbox([8; 32], duration),
                unix_ms() / 1000,
                &Envelopes,
            )
        };
        assert!(retry_request(InboxDuration::OneDay).is_err());
        let Outcome::Sealed(same) = retry_request(InboxDuration::DayWithSetup).unwrap() else {
            panic!()
        };
        // Re-sealing can change the outer packet. Both requests must remain
        // valid envelopes, and only the exact duration may retry.
        assert!(device_chat::from_code(response["code"].as_str().unwrap()).is_ok());
        assert_eq!(response["inbox_request_qrs"].as_array().unwrap().len(), 4);
        assert!(!same.is_empty());
        let batch: Request = serde_json::from_value(json!({
            "action":"check_inbox","linked":true,"consent":true,"inbox_consent":true,
            "device":hex::encode(device),"account":alice.account_id().to_wbg0_string(),
            "contact":contact,"additional":[other.to_wbg0_string()],
            "router":router.to_peer_spec(),"passphrase":"separate fixture"
        }))
        .unwrap();
        assert_eq!(batch.validate().unwrap(), device);
        assert!(
            linked_inbox(root.path(), &phone, batch, "setup")
                .await
                .is_err()
        );
        let inbox = ForegroundInbox::new(root.path(), &phone, bob.account_id(), router);
        assert!(inbox.ready(false).unwrap().remote.is_none());
        assert!(inbox.ready(true).is_err());
        assert!(inbox.stage("before setup").is_err());
        let until = inbox.ready(false).unwrap().expires_at;
        for op in [
            live::Operation::Poll,
            live::Operation::Stage("before setup"),
        ] {
            assert!(
                phone
                    .device_text(
                        Endpoint::Linked,
                        bob.account_id(),
                        Action::LocalQueue(until, op),
                        unix_ms() / 1000,
                        &Envelopes,
                    )
                    .is_err()
            );
        }
        let wrong = RouteHop::new("127.0.0.1:48021", [8; 32]);
        assert!(
            ForegroundInbox::new(root.path(), &phone, bob.account_id(), wrong)
                .ready(false)
                .is_err()
        );
        let current = unix_ms() / 1000;
        assert_eq!(phone.linked_inbox_contacts(current).unwrap().len(), 2);
        let windows = phone.linked_inbox_directory(current).unwrap().access;
        assert_eq!(windows.len(), 2);
        for window in windows {
            assert!(!window.established);
            let saved = phone.saved_inbox(&window.contact, current).unwrap();
            let shown = if window.contact == contact {
                &short_window
            } else {
                &response["inbox"]
            };
            assert_eq!(shown, &serde_json::to_value(&saved).unwrap());
            let approve_by = window.expires_at - if window.contact == contact { 0 } else { 86_400 };
            assert_eq!(
                serde_json::to_value(&window).unwrap()["setup"],
                shown["setup"]
            );
            assert_eq!(
                serde_json::to_value(saved).unwrap(),
                json!({"state":"waiting","expires_at":window.expires_at,
                    "setup":{"kind":"requested","approve_by":approve_by,"shared_route":false,
                        "duration":if window.contact == contact { "preview" } else { "day_with_setup" }}})
            );
        }
        for time in [current + 900, now + 86_400] {
            let windows = phone.linked_inbox_directory(time).unwrap().access;
            assert_eq!(windows.len(), 1);
            assert_eq!(windows[0].contact, other.to_wbg0_string());
            assert_eq!(
                phone.linked_inbox_contacts(time).unwrap(),
                [other.to_wbg0_string()]
            );
        }
        assert!(
            phone
                .linked_inbox_contacts(current + 87_300)
                .unwrap()
                .is_empty()
        );
        assert!(phone.linked_inbox_contacts(now).unwrap().is_empty());
        let notice = owner.revoke_device_link(&alice, &device).unwrap();
        phone.apply_device_revocation(&notice).unwrap();
        assert!(phone.linked_inbox_contacts(now).is_err());
        assert!(phone.linked_inbox_directory(now).is_err());
        assert!(!settings.exists());
    }

    #[test]
    fn mobile_device_text_codes_connect_two_profiles_and_one_link() {
        let root = tempfile::tempdir().unwrap();
        let original = tempfile::tempdir().unwrap();
        let remote = tempfile::tempdir().unwrap();
        let alice = IdentityKeyPair::generate().unwrap();
        let bob = IdentityKeyPair::generate().unwrap();
        let owner = vault(original.path(), &alice);
        let peer = vault(remote.path(), &bob);
        let a = conversation_with(&peer, &bob, &alice);
        let b = conversation_with(&owner, &alice, &bob);
        let dir = root.path().join("device-link");
        std::fs::create_dir(&dir).unwrap();
        let (link, key) = linked(&owner, &alice, &dir);
        drop(link);
        let request =
            |action: &str, linked: bool, account: &str, contact: &str, input: &str| -> Request {
                serde_json::from_value(json!({
                    "action":action,"linked":linked,"consent":true,
                    "device":hex::encode(key),"account":account,"contact":contact,
                    "passphrase":"separate fixture","input":input,
                }))
                .unwrap()
            };
        let phone = |op: &str, code: &str| {
            let req = request(op, true, &a, &b, code);
            linked_action(root.path(), &req, req.validate()?, true)
        };
        let contact = |op: &str, code: &str| {
            let req = request(op, false, &b, &a, code);
            req.exchange(&peer, Some(&bob), req.validate()?)
        };
        assert!(phone("accept", "unrelated").is_err());
        assert!(contact("request", "").is_err());
        let req = request("request", true, &a, &b, "");
        assert!(linked_action(root.path(), &req, key, false).is_err());
        let offer = phone("request", "").unwrap();
        let check_frames = |result: &Value, kind: &str| {
            let code = result["code"].as_str().unwrap();
            let frames = super::super::device_link::offline_qrs(code, kind).unwrap();
            assert!(matches!(frames.len(), 1 | 4 | 16));
            assert!(result["offline_qrs"] == json!(frames));
        };
        check_frames(&offer, "REQUEST");
        let code = offer["code"].as_str().unwrap();
        assert!(device_chat::from_code(&format!("{code} ")).is_err());
        assert!(device_chat::from_code("WBG-DM1:AA").is_err());
        let req = request("approve", false, &a, &b, code);
        let grant = req
            .exchange(&owner, Some(&alice), req.validate().unwrap())
            .unwrap();
        let notice = owner.device_revocation_notice(&alice, &key);
        assert!(notice.is_err());
        drop(owner);
        let approval = grant["code"].as_str().unwrap();
        check_frames(&grant, "APPROVAL");
        assert_eq!(contact("accept", approval).unwrap()["accepted"], true);
        assert!(contact("accept", approval).is_err());
        let outgoing = contact("send", "first text").unwrap();
        check_frames(&outgoing, "TEXT");
        let packet = outgoing["code"].as_str().unwrap();
        assert_eq!(
            phone("read", packet).unwrap()["messages"][0]["body"],
            "first text"
        );
        assert!(phone("read", packet).is_err());
        let reply = phone("send", "<b>test</b>").unwrap();
        check_frames(&reply, "TEXT");
        let retry = phone("retry", "").unwrap();
        assert!(retry["code"] == reply["code"] && retry["offline_qrs"] == reply["offline_qrs"]);
        assert_eq!(
            contact("read", reply["code"].as_str().unwrap()).unwrap()["messages"][0]["body"],
            "<b>test</b>"
        );
        assert_eq!(
            phone("show", "").unwrap()["messages"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let owner = VaultDb::open_existing(original.path(), b"fixture").unwrap();
        let notice = owner.revoke_device_link(&alice, &key).unwrap();
        assert_eq!(contact("revoke", &notice).unwrap()["revoked"], true);
        assert!(contact("send", "late").is_err());
        VaultDb::open_existing(&dir, b"separate fixture")
            .unwrap()
            .apply_device_revocation(&notice)
            .unwrap();
        assert!(phone("show", "").is_err());
    }
}
