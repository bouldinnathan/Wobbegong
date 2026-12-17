//! Actual attachment-owned selection bookkeeping; never native/GUI authority.
use super::{ClientAttachmentErrorV1, LinuxClientAttachmentV1, Phase, Result};
use crate::{
    AttachmentStorageV1, CoreProfileDetachWorkV1, CoreProfileSelectionWorkV1, LinuxClientChildV1,
    LinuxCoreSessionV1, LinuxProtocolOwnerV1,
};
use profiles::NativeProfileAttachmentV1;

/// One checked local profile-detach exit, not native or cleanup authority.
///
/// The actual owned core completed Detach and its exact terminal ACK, all sealed
/// output was written, and the exclusive child owner reaped exit zero under the
/// original deadline. Local core/storage ownership is closed before issuance.
/// This does not prove peer consumption, descendants, bootstrap-worker joins,
/// erasure, display/human admission or Quiesced. It cannot resume an attachment.
#[derive(Debug, PartialEq, Eq)]
pub struct ClientProfileExitV1 {
    _private: (),
}

pub(super) enum ProfileMode {
    Disabled,
    Configured(NativeProfileAttachmentV1),
    Attached,
}
impl ProfileMode {
    pub(super) fn core(
        &mut self,
        protocol: LinuxProtocolOwnerV1,
        storage: AttachmentStorageV1,
        unlock_intents: bool,
    ) -> Result<LinuxCoreSessionV1> {
        match std::mem::replace(self, Self::Attached) {
            Self::Disabled => {
                *self = Self::Disabled;
                if unlock_intents {
                    return Err(ClientAttachmentErrorV1);
                }
                LinuxCoreSessionV1::new(protocol, storage).map_err(|_| ClientAttachmentErrorV1)
            }
            Self::Configured(profiles) => {
                if unlock_intents {
                    #[cfg(feature = "linux-core-unlock-intent-evidence")]
                    return LinuxCoreSessionV1::with_unlock_intent_handoff(
                        protocol, storage, profiles,
                    )
                    .map_err(|_| ClientAttachmentErrorV1);
                    #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
                    return Err(ClientAttachmentErrorV1);
                }
                LinuxCoreSessionV1::with_profile_handoff(protocol, storage, profiles)
                    .map_err(|_| ClientAttachmentErrorV1)
            }
            Self::Attached => Err(ClientAttachmentErrorV1),
        }
    }
}

impl LinuxClientAttachmentV1 {
    /// Install bounded invitation-file intake on this exact unlocked child/core.
    /// This grants neither native issuance, a file write nor a successful view.
    /// # Errors
    /// Foreign/retired catalogue, child/desktop loss or exhausted core backing.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_contact_invitation_handoff(
        &mut self,
        catalogue: &crate::CoreConversationListHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreContactInvitationHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_contact_invitation_handoff(catalogue)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install exact recorded-contact selection intake on this child and desktop.
    /// This grants neither native resolution nor a successful conversation view.
    /// # Errors
    /// Foreign/duplicate/unrecorded outcome, original child/desktop or storage loss.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_conversation_selection_handoff(
        &mut self,
        resources: &crate::CoreContactOutcomeResourcesV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreConversationSelectionHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_conversation_selection_handoff(resources)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install exact one-use confirmation intake on the actual child and desktop.
    /// This requests a ceremony; it grants no human verification or native mutation.
    /// # Errors
    /// Foreign/duplicate/retired comparison scope, lost child/desktop or storage.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_contact_confirmation_handoff(
        &mut self,
        comparison: &crate::CoreContactComparisonHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreContactConfirmationHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_contact_confirmation_handoff(comparison)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install exact comparison intake on this actual unlocked child/core.
    /// This grants no native result, comparison ceremony, intent or pin authority.
    /// # Errors
    /// Foreign/missing/retired input scope, lost child/desktop or storage failure.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_contact_comparison_handoff(
        &mut self,
        catalogue: &crate::CoreConversationListHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreContactComparisonHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_contact_comparison_handoff(catalogue)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install bounded unverified-history uploads on the actual unlocked child.
    /// The same completed core scope, live child and trusted desktop are required.
    /// This is input storage, never contact comparison or native pin authority.
    /// # Errors
    /// Foreign/duplicate parent, lost child/desktop/scope or exhausted storage.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_history_candidate_ingress(
        &mut self,
        catalogue: &crate::CoreConversationListHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_history_candidate_ingress(catalogue)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install explicit catalogue intake on this exact post-startup child/core.
    /// The non-cloneable completed unlock belongs to that core; this is not
    /// native authentication, a read provider or private-output permission.
    /// # Errors
    /// Wrong scope/mode, startup/desktop/child loss or duplicate intake stops the
    /// attachment without relinquishing its exact cleanup responsibility.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_conversation_list_handoff(
        &mut self,
        scope: crate::CoreCompletedUnlockV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreConversationListHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_conversation_list_handoff(scope)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install bounded recovery intake alongside ordinary content intake on the
    /// same completed-unlock lifetime. The catalogue handoff supplies only an
    /// internal sibling scope; public scope handles remain non-cloneable.
    /// # Errors
    /// Foreign/retired catalogue, wrong child mode or unavailable desktop stops
    /// the attachment and requests closure.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_recovery_handoff(
        &mut self,
        catalogue: &crate::CoreConversationListHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreRecoveryHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let scope = catalogue
                .sibling_unlock_scope()
                .map_err(|_| ClientAttachmentErrorV1)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_recovery_handoff(scope)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install fixed message intake for this child's existing catalogue handoff.
    /// This bookkeeping step grants no native read or private-output authority.
    /// # Errors
    /// Foreign/duplicate intake, child/startup/desktop loss or exhausted storage.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_message_page_handoff(
        &mut self,
        catalogue: &crate::CoreConversationListHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreMessagePageHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_message_page_handoff(catalogue)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install fixed draft intake for this child's existing catalogue handoff.
    /// This bookkeeping step grants no native preparation or private-output authority.
    /// # Errors
    /// Foreign/duplicate intake, child/startup/desktop loss or exhausted storage.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_message_draft_handoff(
        &mut self,
        catalogue: &crate::CoreConversationListHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreMessageDraftHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_message_draft_handoff(catalogue)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install explicit send intake under this child's exact original draft handoff.
    /// This grants no native mutation, transmission, successful output or new lifetime.
    /// # Errors
    /// Foreign/duplicate intake, child/startup/desktop loss or exhausted storage.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_message_send_handoff(
        &mut self,
        drafts: &crate::CoreMessageDraftHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreMessageSendHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_message_send_handoff(drafts)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Withdraw the original draft and begin send-output drain under this child's
    /// live startup/desktop checks. This grants no native dispatch or consent.
    /// # Errors
    /// Foreign/repeated work or backing, unavailable core, child/desktop loss.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn begin_message_send_output_retirement(
        &mut self,
        work: &crate::CoreMessageSendWorkV1,
        draft: &crate::CoreMessageDraftResourcesV1,
        data: &crate::CoreMessageSendDataChargeV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .begin_message_send_output_retirement(work, draft, data)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Observe the exact original send drain under actual child/desktop checks.
    /// A drained result grants no mutation, transmission or successful outcome.
    /// # Errors
    /// Foreign/not-started work, failed original guards, expiry or child loss.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn poll_message_send_output_retirement(
        &mut self,
        work: &crate::CoreMessageSendWorkV1,
        draft: &crate::CoreMessageDraftResourcesV1,
        data: &crate::CoreMessageSendDataChargeV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let drained = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .poll_message_send_output_retirement(work, draft, data)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(drained)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install fixed journal intake under this actual child's completed catalogue scope.
    /// This grants neither native reading, successful output nor contact abandonment.
    /// # Errors
    /// Foreign/duplicate parent, child/desktop/scope loss or exhausted backing stops attachment.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_contact_journal_handoff(
        &mut self,
        catalogue: &crate::CoreConversationListHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreContactJournalHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_contact_journal_handoff(catalogue)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install abandonment preparation under this child's exact journal intake.
    /// This grants no native read, account check, consent or mutation authority.
    /// # Errors
    /// Foreign/duplicate intake or actual child/desktop/storage loss stops attachment.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_contact_abandonment_preview_handoff(
        &mut self,
        journal: &crate::CoreContactJournalHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreContactAbandonmentPreviewHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_contact_abandonment_preview_handoff(journal)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Install one-use confirmation intake under this child's exact preview owner.
    /// A GUI request supplies intent only; fresh account and trusted native consent
    /// plus the safe persistent transition remain the endpoint's responsibility.
    /// # Errors
    /// Foreign/duplicate intake or actual child/desktop/storage loss stops attachment.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn install_contact_abandonment_confirmation_handoff(
        &mut self,
        preview: &crate::CoreContactAbandonmentPreviewHandoffV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreContactAbandonmentConfirmationHandoffV1> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let handoff = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .install_contact_abandonment_confirmation_handoff(preview)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(handoff)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Begin exact abandonment output retirement under this actual child and desktop.
    /// The endpoint still owes original typed consent and all native mutation checks.
    /// # Errors
    /// Foreign/repeated work, unavailable core or child/desktop loss stops the child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn begin_abandonment_output_retirement(
        &mut self,
        work: &crate::CoreContactAbandonmentConfirmationWorkV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .begin_abandonment_output_retirement(work)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Drive the exact core retirement behind actual child/desktop checks.
    /// The result observes output drain only, never fresh consent or a native effect.
    /// # Errors
    /// Wrong work/core, failed guards, original expiry or child/desktop loss.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn poll_abandonment_output_retirement(
        &mut self,
        work: &crate::CoreContactAbandonmentConfirmationWorkV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let drained = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .poll_abandonment_output_retirement(work)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(drained)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Begin exact contact-confirmation output retirement for this child/desktop.
    /// The endpoint still owes its original fresh prompt receipt and native checks.
    /// # Errors
    /// Foreign/repeated work, unavailable core or child/desktop loss stops the child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn begin_contact_output_retirement(
        &mut self,
        work: &crate::CoreContactConfirmationWorkV1,
        backing: &crate::CoreContactPromptBackingV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .begin_contact_output_retirement(work, backing)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Observe both original encrypted output lanes under actual child checks.
    /// The result grants no consent, native write or successful contact result.
    /// # Errors
    /// Wrong work/core, failed guards, original expiry or child/desktop loss.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn poll_contact_output_retirement(
        &mut self,
        work: &crate::CoreContactConfirmationWorkV1,
        backing: &crate::CoreContactPromptBackingV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            let drained = match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .poll_contact_output_retirement(work, backing)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check_unlock_desktop(desktop)?;
            Ok(drained)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Forward a fixed retained comparison preview to this actual child's core.
    /// This publishes no trust, confirmation or contact mutation. The endpoint
    /// must retain the original candidate/native guards and ongoing supervision.
    /// # Errors
    /// Wrong reservation/core, child/desktop loss or failed completion stops attachment.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_contact_comparison(
        &mut self,
        reservation: &crate::CoreContactComparisonReservationV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_contact_comparison(reservation, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Forward trusted endpoint completion to this actual child's exact core.
    /// Native provenance is established by the fixed endpoint adapter, not by
    /// candidate syntax or a narrowing guard. Continued supervision is required.
    /// # Errors
    /// Wrong reservation/core, child/desktop/startup loss or core refusal stops
    /// the attachment; no resource publication or peer receipt is implied.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_catalogue_completion(
        &mut self,
        reservation: &crate::CoreConversationListReservationV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_catalogue_completion(reservation, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Forward the fixed endpoint's retained journal completion to this actual child.
    /// Continued native/source/desktop supervision remains required; this forwarding
    /// neither authenticates candidate data nor establishes peer or GUI receipt.
    /// # Errors
    /// Wrong core/reservation, lost child/desktop/startup or refusal stops the child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_journal_completion(
        &mut self,
        reservation: &crate::CoreContactJournalReservationV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_journal_completion(reservation, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Forward the fixed endpoint's retained abandonment preview to this actual child.
    /// Continued native/source/desktop supervision remains required; this forwarding
    /// neither authenticates candidate data nor establishes peer or GUI receipt.
    /// # Errors
    /// Wrong core/reservation, lost child/desktop/startup or refusal stops the child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_abandonment_preview(
        &mut self,
        reservation: &crate::CoreContactAbandonmentResourcesV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_abandonment_preview(reservation, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Finish this core's exact collected message send outcome for disposal only.
    /// The native owner still owes exact native-job retirement.
    /// # Errors
    /// Foreign, premature, repeated or lost disposal stops this actual child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn finish_owned_message_send_outcome(
        &mut self,
        resources: &crate::CoreMessageSendOutcomeResourcesV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .finish_owned_message_send_outcome(resources)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Record the fixed endpoint's exact original committed message send outcome.
    /// Original native/draft provenance and source supervision remain required.
    /// # Errors
    /// Foreign/lost core, child, desktop or resources stop this actual child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_message_send_outcome(
        &mut self,
        resources: &crate::CoreMessageSendOutcomeResourcesV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_message_send_outcome(resources, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Finish this core's exact collected contact outcome for disposal only.
    /// The native owner still owes exact prompt and native-job retirement.
    /// # Errors
    /// Foreign, premature, repeated or lost disposal stops this actual child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn finish_owned_contact_outcome(
        &mut self,
        resources: &crate::CoreContactOutcomeResourcesV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .finish_owned_contact_outcome(resources)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Record the fixed native owner's exact resolved conversation and original contact.
    /// Actual native provenance and original source supervision remain required.
    /// # Errors
    /// Foreign/lost core, child, desktop or resources stops this actual child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_conversation_completion(
        &mut self,
        resources: &crate::CoreConversationResourcesV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_conversation_completion(resources, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Record the fixed endpoint's exact original committed contact outcome.
    /// Original native/consent provenance and source supervision remain required.
    /// # Errors
    /// Foreign/lost core, child, desktop or resources stop this actual child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_contact_outcome(
        &mut self,
        resources: &crate::CoreContactOutcomeResourcesV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_contact_outcome(resources, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Finish this core's exact collected abandonment outcome for disposal only.
    /// The native owner still owes exact authentication-job and worker retirement.
    /// # Errors
    /// Foreign, premature, repeated or lost disposal stops this actual child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn finish_owned_abandonment_outcome(
        &mut self,
        resources: &crate::CoreContactAbandonmentOutcomeResourcesV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .finish_owned_abandonment_outcome(resources)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Record the fixed endpoint's exact original committed abandonment outcome.
    /// Original native/consent provenance and source supervision remain required.
    /// # Errors
    /// Foreign/lost core, child, desktop or resources stop this actual child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_abandonment_outcome(
        &mut self,
        resources: &crate::CoreContactAbandonmentOutcomeResourcesV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_abandonment_outcome(resources, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Forward the fixed endpoint's retained message completion to this child's core.
    /// Native provenance and continuous source supervision remain the endpoint's
    /// responsibility. Queue acceptance does not establish peer or GUI receipt.
    /// # Errors
    /// Wrong core/reservation, child/desktop/startup loss or refusal stops this child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_message_completion(
        &mut self,
        reservation: &crate::CoreMessagePageReservationV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_message_completion(reservation, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Forward the fixed endpoint's retained draft preview under the original core.
    /// Native provenance stays with that endpoint; preparation grants no sending.
    /// # Errors
    /// Wrong core/resources, child/desktop/startup loss or refusal stops this child.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_draft_completion(
        &mut self,
        resources: &crate::CoreMessageDraftResourcesV1,
        view: &contract::response::UntrustedViewV1<'_>,
        constraints: [channel::TlsOutputConstraintV1; 4],
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) if self.unlock_intents => core
                    .record_owned_draft_completion(resources, view, constraints)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check_unlock_desktop(desktop)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// A scheduling hint for explicit retained-intent mode, never permission.
    /// Ordinary attachment constructors return false even with the feature on.
    /// # Errors
    /// Any actual child/core/storage failure fences the owner and requests stop.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub fn has_pending_unlock_intent(&mut self) -> Result<bool> {
        let result = (|| {
            self.check()?;
            let pending = if self.unlock_intents {
                match self.phase.as_mut() {
                    Some(Phase::Core(core)) => core
                        .has_pending_unlock_intent()
                        .map_err(|_| ClientAttachmentErrorV1)?,
                    Some(_) => false,
                    None => return Err(ClientAttachmentErrorV1),
                }
            } else {
                false
            };
            self.check()?;
            Ok(pending)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Join this actual child/core's retained request to its exact profile owner.
    /// No numeric identity, caller authorization Boolean or native result enters.
    /// # Errors
    /// Wrong mode/core/profile, noncurrent work, or child/core/storage loss closes
    /// the attachment and requests stop; exact cleanup ownership stays here.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub fn check_owned_unlock_intent(
        &mut self,
        intent: &crate::CoreUnlockIntentV1,
        profiles: &NativeProfileAttachmentV1,
    ) -> Result<()> {
        let result = (|| {
            fixture_guard!(self.check(), "native-child-unlock-before-refused")?;
            if !self.unlock_intents {
                return Err(ClientAttachmentErrorV1);
            }
            match (&self.profiles, self.phase.as_mut()) {
                (ProfileMode::Attached, Some(Phase::Core(core))) => fixture_guard!(
                    core.check_owned_unlock_intent(intent, profiles)
                        .map_err(|_| ClientAttachmentErrorV1),
                    "native-child-unlock-core-refused"
                )?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            fixture_guard!(self.check(), "native-child-unlock-after-refused")
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Bookkeeping after the trusted endpoint's actual authenticated native open.
    /// The endpoint continues checking native custody/source ownership before
    /// every output step. This method verifies this exact live child, encrypted
    /// renderer startup and explicit trusted-desktop selection; it is not OS,
    /// compositor, human-input or pixel attestation.
    /// # Errors
    /// Wrong owner/mode/desktop, incomplete startup or repeated completion closes
    /// the attachment while retaining its exact child cleanup responsibility.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn record_owned_unlock_completion(
        &mut self,
        intent: &crate::CoreUnlockIntentV1,
        profiles: &NativeProfileAttachmentV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_owned_unlock_intent(intent, profiles)?;
            self.check_unlock_desktop(desktop)?;
            match self.phase.as_mut() {
                Some(Phase::Core(core)) => core
                    .record_owned_unlock_completion(intent, profiles)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            }
            self.check()
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Retain this actual post-startup child's completed core lifetime once.
    ///
    /// `None` waits for successful terminal queueing, not another authentication.
    /// Requires the exact intent/profile and explicit trusted desktop plus the
    /// encrypted renderer exchange. This does not attest a human/compositor or
    /// authorize private output; continuous native/source checks remain external.
    /// # Errors
    /// Repeated issuance or wrong/lost child, core, profile, desktop or storage
    /// closes the attachment and requests stop while retaining cleanup ownership.
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-renderer-startup-evidence"
    ))]
    pub fn take_completed_unlock_scope(
        &mut self,
        intent: &crate::CoreUnlockIntentV1,
        profiles: &NativeProfileAttachmentV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<Option<crate::CoreCompletedUnlockV1>> {
        let result = (|| {
            self.check_owned_unlock_intent(intent, profiles)?;
            self.check_unlock_desktop(desktop)?;
            let scope = match self.phase.as_mut() {
                Some(Phase::Core(core)) => core
                    .take_completed_unlock_scope(intent, profiles)
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check()?;
            Ok(scope)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Explicit retained-intent mode for a trusted future authentication join.
    /// This retains the actual child/core and does not enable an authentication
    /// provider, unlock, private output or the normal profile launcher. The
    /// enclosing native driver still owes continuous session/child/source checks.
    /// Failure returns the closed owner retaining exact child cleanup.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    #[must_use]
    pub fn start_with_unlock_intent_handoff(
        child: LinuxClientChildV1,
        storage: AttachmentStorageV1,
        profiles: NativeProfileAttachmentV1,
    ) -> Self {
        let mut owner = Self::start_with_profile_handoff(child, storage, profiles);
        if !owner.is_closed() {
            owner.unlock_intents = true;
        }
        owner
    }

    /// Take only this owned child's once-published core Unlock intent.
    /// No core/channel extraction, caller target, password or result is accepted.
    /// # Errors
    /// Wrong mode, child/core/storage/registry loss or expiry requests child stop;
    /// the attachment retains cleanup ownership. A taken ticket still needs
    /// continuous enclosing supervision; it does not poll the child itself.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub fn take_unlock_intent(&mut self) -> Result<Option<crate::CoreUnlockIntentV1>> {
        let result = (|| {
            self.check()?;
            if !self.unlock_intents {
                return Err(ClientAttachmentErrorV1);
            }
            let value = match (&self.profiles, self.phase.as_mut()) {
                (ProfileMode::Attached, Some(Phase::Core(core))) => core
                    .take_unlock_intent()
                    .map_err(|_| ClientAttachmentErrorV1)?,
                (ProfileMode::Configured(profiles), Some(_)) => {
                    profiles
                        .configured_slots()
                        .map_err(|_| ClientAttachmentErrorV1)?;
                    None
                }
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check()?;
            Ok(value)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Take this continuously supervised child's exact passive installation sink.
    /// Core/protocol ownership stays here; native source/child admission remains
    /// the enclosing endpoint's responsibility. No native state is accepted.
    /// # Errors
    /// Lost child/core, original deadline or registry failure requests child stop.
    pub fn take_lifecycle_observation(
        &mut self,
    ) -> Result<Option<crate::CoreLifecycleObservationV1>> {
        let result = (|| {
            self.check()?;
            let value = match (&self.profiles, self.phase.as_mut()) {
                (ProfileMode::Attached, Some(Phase::Core(core))) => core
                    .take_lifecycle_observation()
                    .map_err(|_| ClientAttachmentErrorV1)?,
                (ProfileMode::Configured(profiles), Some(_)) => {
                    profiles
                        .configured_slots()
                        .map_err(|_| ClientAttachmentErrorV1)?;
                    None
                }
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check()?;
            Ok(value)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }
    /// Check for the completed/ACKed sealed phase without driving output.
    ///
    /// Requires the same live child. An enclosing supervisor can first retire
    /// and drain its outstanding membership work before allowing final output.
    /// This observation is neither output drainage nor native permission.
    /// # Errors
    /// Wrong mode, child/core/registry loss or expiry closes and requests stop.
    pub fn is_profile_retiring(&mut self) -> Result<bool> {
        let result = (|| {
            self.check()?;
            let retiring = match (&self.profiles, self.phase.as_mut()) {
                (ProfileMode::Attached, Some(Phase::Core(core))) => core
                    .profile_retirement_state()
                    .map_err(|_| ClientAttachmentErrorV1)?
                    .is_some(),
                (ProfileMode::Configured(_), Some(_)) => false,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check()?;
            Ok(retiring)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    // Unlike ordinary live-child checks this permits exact reaped exit zero,
    // but only after real terminal retirement and fully written prior output.
    // Core and original clocks remain owned for the final supervisor fences.
    fn retirement_exit_ready(&mut self) -> Result<bool> {
        self.clock
            .as_mut()
            .ok_or(ClientAttachmentErrorV1)?
            .check()
            .map_err(|_| ClientAttachmentErrorV1)?;
        if self.renderer_startup == super::RendererStartup::Pending
            || self.storage.is_some()
            || !matches!(self.profiles, ProfileMode::Attached)
        {
            return Err(ClientAttachmentErrorV1);
        }
        let Some(Phase::Core(core)) = self.phase.as_mut() else {
            return Err(ClientAttachmentErrorV1);
        };
        let drained = core
            .profile_retirement_state()
            .map_err(|_| ClientAttachmentErrorV1)?
            .ok_or(ClientAttachmentErrorV1)?;
        let exited = self
            .child
            .poll_exit()
            .map_err(|_| ClientAttachmentErrorV1)?;
        if exited.is_some_and(|status| !status.success() || !drained) {
            return Err(ClientAttachmentErrorV1);
        }
        core.profile_retirement_state()
            .map_err(|_| ClientAttachmentErrorV1)?
            .ok_or(ClientAttachmentErrorV1)?;
        self.clock
            .as_mut()
            .ok_or(ClientAttachmentErrorV1)?
            .check()
            .map_err(|_| ClientAttachmentErrorV1)?;
        Ok(exited.is_some())
    }

    /// Drive only sealed output and observe the exact direct child's exit.
    ///
    /// True means exit zero has been reaped after full local writes. The original
    /// core/deadline is retained; the enclosing source must still be rechecked
    /// before `finish_profile_retirement`. No new input or work is admitted.
    /// # Errors
    /// Premature/nonzero exit, wrong phase, pending-write loss or original expiry
    /// closes local ownership and retains the child for checked cleanup.
    pub fn poll_profile_retirement(&mut self) -> Result<bool> {
        let result = (|| {
            if self.retirement_exit_ready()? {
                return Ok(true);
            }
            let Some(Phase::Core(core)) = self.phase.as_mut() else {
                return Err(ClientAttachmentErrorV1);
            };
            core.poll_once().map_err(|_| ClientAttachmentErrorV1)?;
            self.retirement_exit_ready()
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Recheck and close one completed local detach/exit, issuing its result once.
    ///
    /// Performs no protocol I/O and never kills a live child to obtain success.
    /// The enclosing owner still owes source/controller/worker cleanup and cannot
    /// convert this local result to Quiesced or a production enable condition.
    /// # Errors
    /// Unfinished, repeated, stale, nonzero or uncertain exit requests stop and
    /// produces no result; exact child cleanup remains owned by this attachment.
    pub fn finish_profile_retirement(&mut self) -> Result<ClientProfileExitV1> {
        let result = self.retirement_exit_ready().and_then(|ready| {
            if !ready {
                return Err(ClientAttachmentErrorV1);
            }
            Ok(ClientProfileExitV1 { _private: () })
        });
        // On success the exact child is already reaped; this closes the core
        // before any enclosing native-state destructor, without signaling it.
        self.request_stop();
        result
    }

    /// Own an exact child and unselected registry attachment for trusted endpoint
    /// selection orchestration. Normal `start` remains diagnostic-only.
    /// No core/protocol extraction, caller tokens, paths or native result inputs.
    /// This is not peer/display admission, an installed launcher or unlock.
    /// The endpoint must consume work through its continuously supervised driver.
    /// Failure returns a closed owner retaining the child for checked cleanup.
    #[must_use]
    pub fn start_with_profile_handoff(
        child: LinuxClientChildV1,
        storage: AttachmentStorageV1,
        profiles: NativeProfileAttachmentV1,
    ) -> Self {
        let mut owner = Self::start(child, storage);
        if owner.is_closed() || !matches!(profiles.selection(), Ok(None)) {
            owner.request_stop();
            return owner;
        }
        owner.profiles = ProfileMode::Configured(profiles);
        if owner.require_profile_handoff().is_err() {
            owner.request_stop();
        }
        owner
    }

    /// Check untouched actual profile configuration before supervised bootstrap.
    /// No Boolean here grants native, display or human authorization.
    /// # Errors
    /// Wrong mode, selected/closed registry or progressed/expired child startup
    /// closes local ownership but retains direct-child cleanup.
    pub fn require_profile_handoff(&mut self) -> Result<()> {
        let result = (|| {
            self.require_unstarted()?;
            let ProfileMode::Configured(profiles) = &self.profiles else {
                return Err(ClientAttachmentErrorV1);
            };
            if profiles
                .selection()
                .map_err(|_| ClientAttachmentErrorV1)?
                .is_some()
            {
                return Err(ClientAttachmentErrorV1);
            }
            self.check()
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Check for untaken profile work or lifecycle sinks without consuming them.
    /// This checked scheduling hint neither authorizes native work nor replaces
    /// the getters or continued progress of already-retained work.
    /// # Errors
    /// Wrong mode, closed child/core, expired work or uncertain registry ownership
    /// requests child stop while retaining cleanup ownership.
    pub fn has_pending_profile_handoff(&mut self) -> Result<bool> {
        let result = (|| {
            self.check()?;
            let pending = match (&self.profiles, self.phase.as_mut()) {
                (ProfileMode::Attached, Some(Phase::Core(core))) => core
                    .has_pending_profile_handoff()
                    .map_err(|_| ClientAttachmentErrorV1)?,
                (ProfileMode::Configured(profiles), Some(_)) => {
                    profiles
                        .configured_slots()
                        .map_err(|_| ClientAttachmentErrorV1)?;
                    false
                }
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check()?;
            Ok(pending)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Scheduling hint for an admitted profile transition, never permission to
    /// change native state or acknowledge cleanup. Retained work still needs its
    /// exact getter after Accepted and independent source/child checks.
    /// # Errors
    /// Wrong mode or any ordinary child/core/deadline/registry failure.
    pub fn profile_transition_pending(&mut self) -> Result<bool> {
        let result = (|| {
            self.check()?;
            let pending = match (&self.profiles, self.phase.as_mut()) {
                (ProfileMode::Attached, Some(Phase::Core(core))) => core
                    .profile_transition_pending()
                    .map_err(|_| ClientAttachmentErrorV1)?,
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check()?;
            Ok(pending)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Take one published/admitted selection from THIS child-owned core.
    /// The original core, storage and protocol never leave this attachment.
    /// Only core bookkeeping is transferred; the trusted endpoint still owes
    /// actual native source/child checks before completing it. No raw IPC use.
    /// # Errors
    /// Wrong mode, closed child/core, expired request or registry uncertainty
    /// fences local ownership and requests child stop, retaining checked cleanup.
    pub fn take_profile_selection(&mut self) -> Result<Option<CoreProfileSelectionWorkV1>> {
        let result = (|| {
            self.check()?;
            let value = match (&self.profiles, self.phase.as_mut()) {
                (ProfileMode::Attached, Some(Phase::Core(core))) => {
                    core.take_profile_selection()
                        .map_err(|_| ClientAttachmentErrorV1)?
                }
                (ProfileMode::Configured(profiles), Some(_)) => {
                    profiles
                        .configured_slots()
                        .map_err(|_| ClientAttachmentErrorV1)?;
                    None
                }
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check()?;
            Ok(value)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Take this supervised child's Accepted terminal detach work. The core,
    /// protocol and storage stay owned here; no native cleanup authority passes.
    /// # Errors
    /// Closed/expired/incorrect ownership requests child stop with cleanup retained.
    pub fn take_profile_detach(&mut self) -> Result<Option<CoreProfileDetachWorkV1>> {
        let result = (|| {
            self.check()?;
            let value = match (&self.profiles, self.phase.as_mut()) {
                (ProfileMode::Attached, Some(Phase::Core(core))) => core
                    .take_profile_detach()
                    .map_err(|_| ClientAttachmentErrorV1)?,
                (ProfileMode::Configured(profiles), Some(_)) => {
                    profiles
                        .configured_slots()
                        .map_err(|_| ClientAttachmentErrorV1)?;
                    None
                }
                _ => return Err(ClientAttachmentErrorV1),
            };
            self.check()?;
            Ok(value)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }
}
