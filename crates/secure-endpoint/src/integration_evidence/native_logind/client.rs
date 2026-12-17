//! Same-adapter process/session observation, never a native dispatch permit.

use super::{Binding, Connection, NativeLogindErrorV1};
use tokio::sync::oneshot;

// The channel exists with the base adapter, but only the explicit feature
// exposes a sender method. No public raw PID, session or permission constructor.
#[cfg_attr(
    not(feature = "native-linux-client-session-evidence"),
    allow(dead_code)
)]
pub(super) struct Query {
    pub(super) revision: u64,
    pub(super) epoch: u64,
    pub(super) deadline: tokio::time::Instant,
    pub(super) answer: oneshot::Sender<Result<MembershipReply, NativeLogindErrorV1>>,
    #[cfg(feature = "native-linux-client-session-evidence")]
    pid: u32,
    #[cfg(feature = "native-linux-client-session-evidence")]
    uid: u32,
    #[cfg(feature = "native-linux-client-session-evidence")]
    pidfd: std::os::fd::OwnedFd,
}

// Description of a completed same-source observation, never a permission.
#[derive(Clone, Copy)]
pub(super) struct MembershipReply {
    #[cfg(feature = "native-linux-client-session-evidence")]
    revision: u64,
    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
    context: [u8; 32],
    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
    account: Option<super::account::SessionAccount>,
}

impl Query {
    // Split only the adapter's same-source check inputs from its cancellation
    // channel. This lets receiver closure wake an in-flight check exactly.
    #[cfg(feature = "native-linux-client-session-evidence")]
    pub(super) fn check_parts(
        &mut self,
    ) -> (
        u32,
        u32,
        &std::os::fd::OwnedFd,
        &mut oneshot::Sender<Result<MembershipReply, NativeLogindErrorV1>>,
    ) {
        (self.pid, self.uid, &self.pidfd, &mut self.answer)
    }

    // Existing held-reply failure fixtures only. This does not enter a real
    // adapter, perform membership, or establish an admitted session context.
    #[cfg(all(test, feature = "native-linux-client-session-tests"))]
    pub(super) fn answer_fixture_revision(self, revision: u64) {
        assert!(
            self.answer
                .send(Ok(MembershipReply {
                    revision,
                    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
                    context: [0; 32],
                    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
                    account: None,
                }))
                .is_ok()
        );
    }

    // Called only after guarded membership, source/status and original-deadline
    // checks. The GUI/caller cannot supply these admitted session properties.
    pub(super) fn respond(
        self,
        binding: &Binding,
        revision: u64,
    ) -> Result<(), NativeLogindErrorV1> {
        #[cfg(not(feature = "native-linux-core-unlock-context-evidence"))]
        let _ = binding;
        #[cfg(not(feature = "native-linux-client-session-evidence"))]
        let _ = revision;
        let reply = MembershipReply {
            #[cfg(feature = "native-linux-client-session-evidence")]
            revision,
            #[cfg(feature = "native-linux-core-unlock-context-evidence")]
            context: self.context(binding)?,
            #[cfg(feature = "native-linux-core-unlock-context-evidence")]
            account: Some(super::account::SessionAccount::from_binding(binding)?),
        };
        // A retiring attachment can drop its receiver between the adapter's
        // final cancellation check and this send. No one can use that reply;
        // the shared source remains healthy for its other attached work.
        let _ = self.answer.send(Ok(reply));
        Ok(())
    }

    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
    fn context(&self, binding: &Binding) -> Result<[u8; 32], NativeLogindErrorV1> {
        use sha2::{Digest, Sha256};
        let incarnation = binding
            .incarnation
            .as_ref()
            .ok_or(NativeLogindErrorV1::SourceLost)?;
        let mut digest = Sha256::new();
        digest.update(b"wobbegong.native-unlock-membership-context.v2\0");
        digest.update(binding.owner_uid.to_be_bytes());
        digest.update(binding.uid.to_be_bytes());
        digest.update(self.pid.to_be_bytes());
        digest.update(self.uid.to_be_bytes());
        digest.update(self.revision.to_be_bytes());
        digest.update(self.epoch.to_be_bytes());
        digest.update(incarnation.created.to_be_bytes());
        digest.update(incarnation.leader.to_be_bytes());
        digest.update(incarnation.vt.to_be_bytes());
        for text in [
            binding.owner.as_str(),
            binding.path.as_str(),
            &binding.id,
            &incarnation.scope,
            &incarnation.seat.0,
            incarnation.seat.1.as_str(),
            &incarnation.kind,
        ] {
            let length = u64::try_from(text.len()).map_err(|_| NativeLogindErrorV1::SourceLost)?;
            digest.update(length.to_be_bytes());
            digest.update(text.as_bytes());
        }
        digest.update(
            u64::try_from(incarnation.account.bytes().len())
                .map_err(|_| NativeLogindErrorV1::SourceLost)?
                .to_be_bytes(),
        );
        digest.update(incarnation.account.bytes());
        Ok(digest.finalize().into())
    }
}

#[cfg(not(feature = "native-linux-client-session-evidence"))]
pub(super) fn check(
    _connection: &Connection,
    _binding: &Binding,
    _request: &Query,
) -> std::future::Ready<Result<(), NativeLogindErrorV1>> {
    std::future::ready(Err(NativeLogindErrorV1::SourceLost))
}

#[cfg(feature = "native-linux-client-session-evidence")]
mod enabled {
    use super::super::{
        BUS, BUS_PATH, CALL_LIMIT, MANAGER, MANAGER_PATH, NativeLogindGuardV1, Observed,
        OwnedObjectPath, Policy, PropertyMap, bus_owner, reply, snapshot, value,
    };
    #[cfg(feature = "native-linux-client-attachment-evidence")]
    use super::super::{NativeRendererStartupRequestV1, renderer_startup::RendererStartup};
    use super::{Binding, Connection, MembershipReply, NativeLogindErrorV1, Query, oneshot};
    use rustix::net::UCred;
    use std::{
        fs::File,
        io::Read,
        os::fd::{AsFd, AsRawFd, OwnedFd},
    };
    #[cfg(feature = "native-linux-client-attachment-evidence")]
    use wobbegong_secure_client_session::LinuxClientAttachmentV1;
    use wobbegong_secure_client_session::LinuxClientChildV1;

    type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    type AttachmentExit = wobbegong_secure_client_session::ClientProfileExitV1;
    #[cfg(all(
        feature = "native-linux-client-attachment-evidence",
        not(feature = "native-linux-core-profile-attachment-evidence")
    ))]
    type AttachmentExit = core::convert::Infallible;
    const MAX_PROC_BYTES: usize = 16_384;

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    use super::super::super::{
        FirstDeviceUnlockStateV1, NativeLifecycleControllerV1,
        profiles::{NativeProfileRoleV1, ProfileRoles, SelectedRetirement},
    };

    // This phase begins only after application driving has ended. It cannot
    // renew a child/core/query deadline or permit another application request.
    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    const PROFILE_CLEANUP_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    /// Retained one-shot supervision of an exact child and its owned workers.
    ///
    /// Keep this owner outside borrowed run/cleanup futures. Dropping a run,
    /// including an unpolled run, fences application work but retains join state.
    /// Keep driving the owning `LocalSet` to permit cooperative source cleanup.
    /// Dropping this owner still fences, but cannot synchronously join workers.
    /// Cancelled selection/startup/detach futures transfer their actual selected
    /// owner into this supervisor's single retirement slot. Observations cover
    /// those selected workers too and, when explicitly configured, the direct
    /// credential prompt child. They are NOT GUI `Quiesced`, descendant cleanup
    /// or production authority.
    ///
    /// There is no default/caller-manufactured supervisor:
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::NativeProfileSupervisorV1;
    /// let _ = NativeProfileSupervisorV1::default();
    /// ```
    #[must_use]
    pub struct NativeProfileSupervisorV1<'a> {
        attachment: &'a mut LinuxClientAttachmentV1,
        guard: NativeLogindGuardV1,
        controller: NativeLifecycleControllerV1,
        started: bool,
        cleanup: Option<ProfileCleanup>,
        selected: SelectedRetirement,
        profile_roles: Option<ProfileRoles>,
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        private_revocation_delivery:
            Option<std::rc::Rc<super::super::super::NativePrivateRevocationDeliveryV1>>,
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        private_revocation_reception:
            Option<std::rc::Rc<super::super::super::NativePrivateRevocationReceptionV1>>,
        recovery_handoff: Option<super::super::super::attached_profiles::RecoveryHandoff>,
        completed_recovery: Option<wobbegong_secure_repository_linux::ProfileSlotV1>,
        #[cfg(all(
            feature = "native-linux-core-unlock-composition-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        contact_prompt: super::super::super::contact_supervision::ContactOwner,
        #[cfg(all(
            feature = "native-linux-core-unlock-context-evidence",
            feature = "native-linux-authentication-prompt-evidence"
        ))]
        prompt: super::super::super::unlock_prompt::PromptOwner,
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        unlock_desktop: Option<wobbegong_secure_client_session::TrustedDesktopWaylandV1>,
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        credential_host: super::super::super::credential_host::HostOwner,
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    impl std::fmt::Debug for NativeProfileSupervisorV1<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("NativeProfileSupervisorV1")
                .field("cleanup_state", &self.cleanup_state())
                .finish_non_exhaustive()
        }
    }

    /// Cached local observations only; no value authorizes application work.
    /// Joined states cover the direct child, two bootstrap workers and selected
    /// worker pairs constructed by this run, plus any explicitly configured
    /// direct credential prompt child and cooperative attempt-counter worker;
    /// never descendants, GUI admission or erasure. Whole-owner Drop is not join
    /// evidence for a cooperative thread.
    /// They describe the transferred resources, not a successful run or matching
    /// controller/source pairing; `run` checks pairing separately before driving.
    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum NativeProfileCleanupStateV1 {
        /// No run has been requested and no cleanup has started.
        Ready,
        /// The one-shot run future exists; it may not have been polled yet.
        Running,
        /// Stop requested, but direct-child reaping or worker joins remain pending.
        CleanupPending,
        /// Direct chat/prompt children reaped and all owned bootstrap/selected/
        /// attempt-worker joins succeeded within their original deadlines.
        Joined,
        /// Successful cleanup observed only after the original stop deadline.
        /// Never upgrades to timely completion or orderly application success.
        JoinedAfterDeadline,
        /// Cleanup failed or became uncertain. Other joins/reaping may still be
        /// pending; continued waits retain and observe them without erasing failure.
        CleanupFailed,
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    #[derive(Default)]
    struct BootstrapJoins {
        controller: Option<bool>,
        source: Option<bool>,
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    impl BootstrapJoins {
        fn poll(
            &mut self,
            controller: &mut Option<tokio::task::JoinHandle<()>>,
            source: &mut Option<tokio::task::JoinHandle<Result<()>>>,
            cx: &mut std::task::Context<'_>,
        ) -> bool {
            use std::{future::Future, pin::Pin, task::Poll};
            if self.controller.is_none() {
                let ready = controller.as_mut().map_or(Poll::Ready(false), |task| {
                    Pin::new(task)
                        .poll(cx)
                        .map(|result| result.is_ok() || result.is_err_and(|e| e.is_cancelled()))
                });
                if let Poll::Ready(ok) = ready {
                    self.controller = Some(ok);
                    *controller = None;
                }
            }
            // Do not short-circuit this poll after a failed controller result.
            if self.source.is_none() {
                let ready = source.as_mut().map_or(Poll::Ready(false), |task| {
                    Pin::new(task)
                        .poll(cx)
                        .map(|result| matches!(result, Ok(Ok(()))))
                });
                if let Poll::Ready(ok) = ready {
                    self.source = Some(ok);
                    *source = None;
                }
            }
            self.controller.is_some() && self.source.is_some()
        }

        fn failed(&self) -> bool {
            self.controller == Some(false) || self.source == Some(false)
        }
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    struct ProfileCleanup {
        deadline: tokio::time::Instant,
        joins: BootstrapJoins,
        child_reaped: bool,
        child_failed: bool,
        complete: Option<NativeProfileCleanupStateV1>,
        // Failure has precedence in the public enum. Tests must independently
        // refuse a late join even when that enum remains CleanupFailed.
        #[cfg(test)]
        completed_on_time: Option<bool>,
    }

    #[cfg(all(test, feature = "native-linux-core-profile-attachment-evidence"))]
    impl ProfileCleanup {
        fn record_completed_time(&mut self, earlier_deadline_missed: bool) {
            // Called only after every actual cleanup owner has joined/reaped.
            // Retain that first observation; later waits cannot renew it.
            self.completed_on_time.get_or_insert_with(|| {
                !earlier_deadline_missed && tokio::time::Instant::now() < self.deadline
            });
        }

        fn completed_timely(&self) -> bool {
            self.complete.is_some() && self.completed_on_time == Some(true)
        }
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    struct ProfileRunBorrow<'s, 'a> {
        owner: &'s mut NativeProfileSupervisorV1<'a>,
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    impl Drop for ProfileRunBorrow<'_, '_> {
        fn drop(&mut self) {
            self.owner.begin_cleanup();
        }
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    impl Drop for NativeProfileSupervisorV1<'_> {
        fn drop(&mut self) {
            self.begin_cleanup();
        }
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    impl NativeProfileSupervisorV1<'_> {
        /// Fix each slot's device role before the first run. Omitted slots refuse
        /// selection; an existing recovered store must be explicitly configured.
        /// Legacy callers that omit this method retain first-device semantics.
        /// This metadata grants no authentication, native opening or client authority.
        /// # Errors
        /// Empty/repeated configuration, started/closed supervision or lost original
        /// ownership closes the attachment and retains its checked cleanup.
        pub fn configure_profile_roles(
            &mut self,
            roles: [Option<NativeProfileRoleV1>; 4],
        ) -> Result<()> {
            let result = (|| {
                if self.started || self.cleanup.is_some() || self.profile_roles.is_some() {
                    return refused();
                }
                self.check_owner()?;
                self.profile_roles = Some(
                    ProfileRoles::configured(roles).map_err(|_| NativeLogindErrorV1::SourceLost)?,
                );
                self.check_owner()
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Allow a configured sender to use the exact authenticated slot's
        /// original vault while the selected owner remains unlocked.
        /// # Errors
        /// Refuses repeated setup, absent authentication, or a progressed
        /// or disconnected supervisor.
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        pub fn configure_private_revocation_delivery(
            &mut self,
            delivery: super::super::super::NativePrivateRevocationDeliveryV1,
        ) -> Result<()> {
            let result = (|| {
                if self.started
                    || self.cleanup.is_some()
                    || self.unlock_desktop.is_none()
                    || self.private_revocation_delivery.is_some()
                {
                    return refused();
                }
                self.check_owner()?;
                self.private_revocation_delivery = Some(std::rc::Rc::new(delivery));
                self.check_owner()
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Bind a pinned private listener to one authenticated selected slot.
        /// # Errors
        /// Refuses repeated setup, absent authentication, or a progressed owner.
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        pub fn configure_private_revocation_reception(
            &mut self,
            reception: super::super::super::NativePrivateRevocationReceptionV1,
        ) -> Result<()> {
            let result = (|| {
                if self.started
                    || self.cleanup.is_some()
                    || self.unlock_desktop.is_none()
                    || self.private_revocation_reception.is_some()
                {
                    return refused();
                }
                self.check_owner()?;
                self.private_revocation_reception = Some(std::rc::Rc::new(reception));
                self.check_owner()
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Allow the authenticated renderer to request recovery for its exact
        /// selected profile using the ordinary terminal detach exchange.
        ///
        /// # Errors
        /// Refuses absent authenticated unlock setup, repeated setup, or a
        /// progressed or disconnected supervisor.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub fn enable_recovery_after_detach(&mut self) -> Result<()> {
            let result = (|| {
                if self.started
                    || self.cleanup.is_some()
                    || self.unlock_desktop.is_none()
                    || self.recovery_handoff.is_some()
                {
                    return refused();
                }
                self.check_owner()?;
                self.recovery_handoff = Some(std::rc::Rc::new(std::cell::Cell::new(None)));
                Ok(())
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Take the locally resolved recovery slot following timely cleanup.
        /// A cancelled or unsuccessful renderer run supplies no selection.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub fn take_recovery_selection(
            &mut self,
        ) -> Option<wobbegong_secure_repository_linux::ProfileSlotV1> {
            self.completed_recovery.take()
        }

        /// Explicitly join the configured account prompt and attempt service to
        /// the selected encrypted repository. Requires the peer-renderer run path
        /// and the exact child's explicitly trusted logged-in desktop. No caller
        /// credential result, native state or callback is accepted. The OS,
        /// compositor and same-user environment remain trusted; this is not a
        /// defense against keylogging, screenshots or a compromised endpoint.
        /// Normal constructors/launchers do not enable this evidence mode.
        /// # Errors
        /// Reconfiguration, progressed or mismatched child/desktop closes the
        /// attachment and retains checked cleanup. A missing prompt/service
        /// cannot produce an account check and never opens custody.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub fn enable_authenticated_unlock_on_trusted_desktop(
            &mut self,
            desktop: wobbegong_secure_client_session::TrustedDesktopWaylandV1,
        ) -> Result<()> {
            let result = (|| {
                if self.started || self.cleanup.is_some() || self.unlock_desktop.is_some() {
                    return refused();
                }
                self.attachment
                    .check_launch_desktop(&desktop)
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                self.unlock_desktop = Some(desktop);
                Ok(())
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Start one independently authorized credential host before protocol
        /// progress or selected custody. All four sealed executables/loaders and
        /// the exact child's explicit desktop must already be trusted. The host
        /// is charged to that attachment and retained through cancelled run/wait
        /// borrows. Selected work waits for actual encrypted host pairing.
        /// This configures ownership only: fresh request/account/source/debit and
        /// consent admission remain required; no host requests are dispatched.
        /// Normal launchers do not opt in. Cleanup covers the direct host only.
        /// # Errors
        /// Reconfiguration, progressed/mismatched child or native owner, exhausted
        /// backing, artifact/host failure closes the attachment and retains cleanup.
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        pub fn configure_credential_host(
            &mut self,
            host: wobbegong_secure_client_session::LinuxClientExecutableV1,
            prompt: wobbegong_secure_client_session::LinuxClientExecutableV1,
            worker: wobbegong_secure_client_session::LinuxClientExecutableV1,
            exec: wobbegong_secure_client_session::LinuxClientExecutableV1,
            desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
            policy: ([u8; 32], [u8; 32]),
        ) -> Result<()> {
            let result = (|| {
                if self.started || self.cleanup.is_some() {
                    return refused();
                }
                self.check_owner()?;
                self.credential_host.start(
                    self.attachment,
                    host,
                    prompt,
                    worker,
                    exec,
                    desktop,
                    policy,
                )?;
                self.check_owner()
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Bind the independently admitted protected attempt service for fresh
        /// selected-profile authentication. Configure the credential host first,
        /// before any supervision progress. Duplicated endpoints preserve the
        /// original directory/socket stamps; no discovery, repinning or installation.
        /// # Errors
        /// Repetition, absent host, progressed or lost original child/native owner.
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        pub fn configure_fresh_authentication_service(
            &mut self,
            service: crate::integration_evidence::NativeAuthenticationAttemptServiceV1,
        ) -> Result<()> {
            let result = (|| {
                if self.started || self.cleanup.is_some() {
                    return refused();
                }
                self.check_owner()?;
                self.credential_host.configure_service(service)?;
                self.check_owner()
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Admit sealed contact-prompt bytes before running this exact attachment.
        /// Missing configuration leaves ordinary confirmation intake absent.
        /// Each request spawns a fresh prompt and keeps its original clocks;
        /// cancellation retains the direct child in this supervisor's cleanup.
        /// This selects no contact, supplies no consent and enables no production path.
        /// # Errors
        /// Reconfiguration, started/stopped attachment or mismatched launch desktop.
        #[cfg(all(
            feature = "native-linux-core-unlock-composition-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        pub fn configure_contact_prompt(
            &mut self,
            prompt: wobbegong_secure_client_session::LinuxClientExecutableV1,
            desktop: wobbegong_secure_client_session::TrustedDesktopWaylandV1,
        ) -> Result<()> {
            let result = (|| {
                if self.started || self.cleanup.is_some() {
                    return refused();
                }
                self.attachment
                    .check_launch_desktop(&desktop)
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                self.contact_prompt.configure(prompt, desktop)
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        fn begin_cleanup(&mut self) {
            // Record the original stop before any work, including synchronous
            // child stop. Repeated cancellation/wait calls never renew it.
            self.cleanup.get_or_insert_with(|| ProfileCleanup {
                deadline: tokio::time::Instant::now() + PROFILE_CLEANUP_LIMIT,
                joins: BootstrapJoins::default(),
                child_reaped: false,
                child_failed: false,
                complete: None,
                #[cfg(test)]
                completed_on_time: None,
            });
            self.attachment.request_stop();
            #[cfg(all(
                feature = "native-linux-core-unlock-composition-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            self.contact_prompt.begin_cleanup();
            #[cfg(all(
                feature = "native-linux-authentication-host-evidence",
                feature = "native-linux-core-unlock-composition-evidence"
            ))]
            self.credential_host.begin_cleanup();
            #[cfg(all(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-prompt-evidence"
            ))]
            self.prompt.begin_cleanup();
            self.selected.begin_cleanup();
            self.guard.revoke_and_stop();
            if let Some(task) = &self.controller.task {
                task.abort();
            }
        }

        /// Configure one independently authorized credential prompt before running.
        ///
        /// Requires both explicit request-context and authentication-prompt features.
        /// No account, request digest or deadline is accepted from this caller:
        /// the actual retained Unlock request supplies those inputs. No password
        /// or success flag enters this interface.
        /// The three sealed executables/loaders and selected desktop must already be
        /// trusted. A desktop pathname is not compositor/private-output attestation.
        /// One attempted spawn spends this supervisor's slot, even on refusal; this
        /// is not cross-process or persistent rate limiting. Prompt cleanup is retained
        /// through cancelled run/wait futures and covers the direct child only.
        ///
        /// This pre-authentication join does not unlock custody: even a fresh matching
        /// prompt check is consumed once and the request remains unavailable pending
        /// independent trusted-output/custody admission. Normal launchers do not opt in.
        /// The separate `native-linux-core-unlock-composition-evidence` mode also
        /// requires explicit trusted-desktop enablement and encrypted renderer
        /// startup before consuming that check into selected custody and success.
        /// With `native-linux-core-attempt-composition-evidence`, first configure
        /// an independently admitted attempt service. That mode refuses missing
        /// counter configuration and requires an actual debit before prompt spawn.
        /// It also requires the prompt's desktop to equal the exact live attached
        /// child's retained explicit launch selection on a pristine attachment,
        /// before any bootstrap progress or counter request.
        /// Matching pathnames are not compositor or private-output authentication.
        /// # Errors
        /// Reconfiguration, post-start use, invalid pins or (in counter mode) lost
        /// attachment/desktop consistency fences this supervisor and retains cleanup.
        #[cfg(all(
            feature = "native-linux-core-unlock-context-evidence",
            feature = "native-linux-authentication-prompt-evidence"
        ))]
        pub fn configure_unlock_prompt(
            &mut self,
            prompt: wobbegong_secure_client_session::LinuxClientExecutableV1,
            worker: wobbegong_secure_client_session::LinuxClientExecutableV1,
            exec: wobbegong_secure_client_session::LinuxClientExecutableV1,
            desktop: wobbegong_secure_client_session::TrustedDesktopWaylandV1,
            policy_digests: ([u8; 32], [u8; 32]),
        ) -> Result<()> {
            let result = (|| {
                if self.started || self.cleanup.is_some() {
                    #[cfg(test)]
                    eprintln!("native-unlock-prompt-configure-refusal=supervisor-state");
                    return refused();
                }
                #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
                self.attachment
                    .check_launch_desktop(&desktop)
                    .map_err(|_| {
                        #[cfg(test)]
                        eprintln!("native-unlock-prompt-configure-refusal=retained-child-desktop");
                        NativeLogindErrorV1::SourceLost
                    })?;
                let configured =
                    self.prompt
                        .configure(prompt, worker, exec, desktop, policy_digests);
                #[cfg(test)]
                if configured.is_err() {
                    eprintln!("native-unlock-prompt-configure-refusal=prompt-owner");
                }
                configured
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Configure fresh credential ceremonies for successive checked requests.
        ///
        /// Explicit opt-in, before running, in the joined Unlock evidence mode.
        /// Retains the originally authorized sealed executables and pinned service
        /// endpoint, not a password, counter receipt or account check. Each new
        /// request requires another actual debit and freshly spawned prompt.
        /// Reuse is possible only after the previous concrete result was taken and its
        /// direct prompt/counter worker retired. Cancellation, failed/late cleanup
        /// and service replacement cannot be repaired by starting another request.
        /// The existing one-attempt configuration API remains one-attempt.
        ///
        /// Separately enable trusted-desktop Unlock composition before running.
        /// This does not authenticate that desktop, install PAM/service policy,
        /// bypass cooldown or permit private output. Normal launchers do not opt in.
        /// # Errors
        /// Invalid configuration, reconfiguration or a started/stopped attachment
        /// fences this supervisor and retains its cleanup ownership.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub fn configure_repeatable_unlock_prompt(
            &mut self,
            service: crate::integration_evidence::NativeAuthenticationAttemptServiceV1,
            prompt: wobbegong_secure_client_session::LinuxClientExecutableV1,
            worker: wobbegong_secure_client_session::LinuxClientExecutableV1,
            exec: wobbegong_secure_client_session::LinuxClientExecutableV1,
            desktop: wobbegong_secure_client_session::TrustedDesktopWaylandV1,
            policy_digests: ([u8; 32], [u8; 32]),
        ) -> Result<()> {
            let result = (|| {
                if self.started || self.cleanup.is_some() {
                    return refused();
                }
                self.attachment
                    .check_launch_desktop(&desktop)
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                self.prompt.configure_repeated(
                    service,
                    prompt,
                    worker,
                    exec,
                    desktop,
                    policy_digests,
                )
            })();
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        /// Select the protected attempt service before configuring the prompt.
        ///
        /// No username, UID, request hash, result or deadline enters this API.
        /// The retained native owner supplies them from its actual live request.
        /// A dedicated cooperative thread owns counter crypto and proc reads;
        /// cancelled run/wait borrows retain its handle until explicit cleanup
        /// observes a join. Dropping the whole supervisor only requests stop:
        /// it cannot force-kill or prove retirement of an unfinished thread.
        /// Counter success never grants native/custody unlock or private output.
        /// # Errors
        /// Reconfiguration, wrong ordering or post-start use fences the supervisor.
        #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
        pub fn configure_unlock_attempt_service(
            &mut self,
            service: crate::integration_evidence::NativeAuthenticationAttemptServiceV1,
        ) -> Result<()> {
            let result = if self.started || self.cleanup.is_some() {
                refused()
            } else {
                self.prompt.configure_service(service)
            };
            if result.is_err() {
                self.begin_cleanup();
            }
            result
        }

        fn check_owner(&self) -> Result<()> {
            let same_owner = self
                .guard
                .owner
                .upgrade()
                .is_some_and(|owner| owner.same_channel(&self.controller.requests));
            if !same_owner
                || !self.guard.task_is_live()
                || self
                    .controller
                    .task
                    .as_ref()
                    .is_none_or(tokio::task::JoinHandle::is_finished)
                || self.controller.state() != FirstDeviceUnlockStateV1::Locked
            {
                return refused();
            }
            Ok(())
        }

        /// Read the latest cached observation without polling or granting rights.
        #[must_use]
        pub fn cleanup_state(&self) -> NativeProfileCleanupStateV1 {
            use NativeProfileCleanupStateV1 as State;
            #[cfg(all(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-prompt-evidence"
            ))]
            let prompt_failed = self.prompt.failed();
            #[cfg(not(all(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-prompt-evidence"
            )))]
            let prompt_failed = false;
            #[cfg(all(
                feature = "native-linux-authentication-host-evidence",
                feature = "native-linux-core-unlock-composition-evidence"
            ))]
            let prompt_failed = prompt_failed || self.credential_host.failed();
            #[cfg(all(
                feature = "native-linux-core-unlock-composition-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            let prompt_failed = prompt_failed || self.contact_prompt.failed();
            match &self.cleanup {
                None if self.started => State::Running,
                None => State::Ready,
                Some(cleanup) => cleanup.complete.unwrap_or_else(|| {
                    if cleanup.child_failed
                        || cleanup.joins.failed()
                        || self.selected.failed()
                        || prompt_failed
                    {
                        State::CleanupFailed
                    } else {
                        State::CleanupPending
                    }
                }),
            }
        }

        fn poll_cleanup(&mut self, cx: &mut std::task::Context<'_>) -> bool {
            use NativeProfileCleanupStateV1 as State;
            let cleanup = self
                .cleanup
                .as_mut()
                .expect("cleanup starts before polling");
            if cleanup.complete.is_some() {
                return true;
            }
            if !cleanup.child_reaped {
                match self.attachment.poll_exit() {
                    Ok(Some(_)) => cleanup.child_reaped = true,
                    Ok(None) => (),
                    Err(_) => cleanup.child_failed = true,
                }
            }
            let joined = cleanup
                .joins
                .poll(&mut self.controller.task, &mut self.guard.task, cx);
            let selected_joined = self.selected.poll(cx);
            #[cfg(all(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-prompt-evidence"
            ))]
            let (prompt_joined, prompt_failed, prompt_late) = (
                self.prompt.poll_cleanup(),
                self.prompt.failed(),
                self.prompt.late(),
            );
            #[cfg(not(all(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-prompt-evidence"
            )))]
            let (prompt_joined, prompt_failed, prompt_late) = (true, false, false);
            #[cfg(all(
                feature = "native-linux-authentication-host-evidence",
                feature = "native-linux-core-unlock-composition-evidence"
            ))]
            let (prompt_joined, prompt_failed, prompt_late) = (
                self.credential_host.poll_cleanup() && prompt_joined,
                self.credential_host.failed() || prompt_failed,
                self.credential_host.late() || prompt_late,
            );
            #[cfg(all(
                feature = "native-linux-core-unlock-composition-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            let (prompt_joined, prompt_failed, prompt_late) = (
                self.contact_prompt.poll_cleanup() && prompt_joined,
                self.contact_prompt.failed() || prompt_failed,
                self.contact_prompt.late() || prompt_late,
            );
            if joined && cleanup.child_reaped && selected_joined && prompt_joined {
                cleanup.complete = Some(
                    if cleanup.child_failed
                        || cleanup.joins.failed()
                        || self.selected.failed()
                        || prompt_failed
                    {
                        State::CleanupFailed
                    } else if tokio::time::Instant::now() >= cleanup.deadline
                        || self.selected.late()
                        || prompt_late
                    {
                        State::JoinedAfterDeadline
                    } else {
                        State::Joined
                    },
                );
                #[cfg(test)]
                cleanup.record_completed_time(self.selected.late() || prompt_late);
            }
            cleanup.complete.is_some()
        }

        /// Stop synchronously, then observe cleanup for a bounded interval.
        ///
        /// Budget must be nonzero and at most 60 seconds. Expiration returns the
        /// latest observation; cancellation retains each independently joined
        /// result and every pending handle. Neither action renews the original
        /// five-second stop deadline. Even an invalid or unpolled wait stops work.
        /// `CleanupFailed` is sticky and does not imply every resource is retired.
        /// # Errors
        /// An invalid observation budget returns `CleanupUnconfirmed` after fencing.
        pub fn wait_cleanup(
            &mut self,
            observation_budget: std::time::Duration,
        ) -> impl std::future::Future<Output = Result<NativeProfileCleanupStateV1>> + '_ {
            self.begin_cleanup();
            let now = tokio::time::Instant::now();
            async move {
                if observation_budget.is_zero()
                    || observation_budget > std::time::Duration::from_secs(60)
                {
                    return Err(NativeLogindErrorV1::CleanupUnconfirmed);
                }
                let deadline = now + observation_budget;
                loop {
                    let done =
                        std::future::poll_fn(|cx| std::task::Poll::Ready(self.poll_cleanup(cx)))
                            .await;
                    if done || tokio::time::Instant::now() >= deadline {
                        return Ok(self.cleanup_state());
                    }
                    // Child wait observations are nonblocking. Small bounded ticks
                    // also let the owning LocalSet finish cooperative source work.
                    tokio::time::sleep_until(
                        deadline
                            .min(tokio::time::Instant::now() + std::time::Duration::from_millis(5)),
                    )
                    .await;
                }
            }
        }

        /// Run locked profile supervision once, then check child/bootstrap/selected cleanup.
        /// All original source, startup and core deadlines remain in force.
        /// # Errors
        /// Refuses reused/stopped/mismatched owners, supervision or cleanup faults.
        /// Retain this owner after any error or cancellation for cleanup observation.
        pub fn run<'s>(
            &'s mut self,
            local: &'s tokio::task::LocalSet,
            idle_timeout: std::time::Duration,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 's {
            self.run_mode(
                local,
                idle_timeout,
                super::super::super::core_profiles::Source::System,
                RendererStartup::Automatic,
            )
        }

        /// One-shot profile run with the existing typed renderer-startup rendezvous.
        /// The report is not display admission; the original startup deadline applies.
        /// # Errors
        /// Same refusal and retained-cleanup behavior as `run`.
        pub fn run_with_renderer_startup<'s>(
            &'s mut self,
            local: &'s tokio::task::LocalSet,
            idle_timeout: std::time::Duration,
            request: NativeRendererStartupRequestV1,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 's {
            self.run_mode(
                local,
                idle_timeout,
                super::super::super::core_profiles::Source::System,
                RendererStartup::Requested(request),
            )
        }

        /// Run with the exact child's encrypted renderer Report/Accepted suite.
        ///
        /// Selection precedes initial membership and bootstrap. No in-process
        /// notification, marker or caller readiness value completes startup.
        /// The authenticated peer's public setup claim is not compositor, human
        /// or private-output authority. All existing source and cleanup fences
        /// and original clocks remain in force.
        /// # Errors
        /// Same refusal and retained-cleanup behavior as `run`, plus suite errors.
        #[cfg(feature = "native-linux-renderer-startup-evidence")]
        pub fn run_with_peer_renderer_startup<'s>(
            &'s mut self,
            local: &'s tokio::task::LocalSet,
            idle_timeout: std::time::Duration,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 's {
            self.run_mode(
                local,
                idle_timeout,
                super::super::super::core_profiles::Source::System,
                RendererStartup::PeerPending,
            )
        }

        fn run_mode<'s>(
            &'s mut self,
            local: &'s tokio::task::LocalSet,
            idle_timeout: std::time::Duration,
            source: super::super::super::core_profiles::Source,
            startup: RendererStartup,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 's {
            let admitted = !self.started && self.cleanup.is_none();
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            let admitted = admitted
                && (self.unlock_desktop.is_none()
                    || matches!(startup, RendererStartup::PeerPending));
            self.started = true;
            // Exists before the async body: unpolled Drop is a synchronous fence.
            let pending = ProfileRunBorrow { owner: self };
            async move {
                let result = if admitted {
                    match pending.owner.check_owner() {
                        Ok(()) => {
                            let profiles = super::super::super::attached_profiles::AttachedProfiles::new_retained(
                                local, idle_timeout, source, pending.owner.selected.clone(),
                            ).with_profile_roles(pending.owner.profile_roles.unwrap_or_default())
                             .with_recovery_handoff(pending.owner.recovery_handoff.clone());
                            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                            let profiles = profiles.with_private_revocation_delivery(
                                pending.owner.private_revocation_delivery.clone(),
                            );
                            #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                            let profiles = profiles.with_private_revocation_reception(
                                pending.owner.private_revocation_reception.clone(),
                            );
                            #[cfg(all(
                                feature = "native-linux-core-unlock-context-evidence",
                                feature = "native-linux-authentication-prompt-evidence"
                            ))]
                            let profiles = profiles.with_prompt(pending.owner.prompt.clone());
                            #[cfg(all(
                                feature = "native-linux-core-unlock-composition-evidence",
                                feature = "native-linux-contact-ceremony-prompt-evidence"
                            ))]
                            let profiles =
                                profiles.with_contact_prompt(pending.owner.contact_prompt.clone());
                            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                            let profiles =
                                profiles.with_unlock_desktop(pending.owner.unlock_desktop.clone());
                            #[cfg(all(
                                feature = "native-linux-authentication-host-evidence",
                                feature = "native-linux-core-unlock-composition-evidence"
                            ))]
                            let profiles = profiles
                                .with_credential_host(pending.owner.credential_host.clone());
                            pending
                                .owner
                                .guard
                                .drive_attachment_mode(
                                    pending.owner.attachment,
                                    startup,
                                    Some(profiles),
                                )
                                .await
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    refused()
                };
                let state = pending.owner.wait_cleanup(PROFILE_CLEANUP_LIMIT).await?;
                if state != NativeProfileCleanupStateV1::Joined {
                    return Err(NativeLogindErrorV1::CleanupUnconfirmed);
                }
                if result.is_ok() {
                    pending.owner.completed_recovery = pending
                        .owner
                        .recovery_handoff
                        .take()
                        .and_then(|handoff| handoff.take());
                }
                result
            }
        }

        #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
        pub(in super::super::super) fn fixture_attachment_closed(&self) -> bool {
            self.attachment.is_closed()
        }

        #[cfg(all(
            test,
            feature = "native-linux-authentication-host-tests",
            feature = "native-linux-core-unlock-context-tests",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        pub(in super::super::super) fn fixture_cleanup_complete(&self) -> bool {
            self.cleanup
                .as_ref()
                .is_some_and(|cleanup| cleanup.complete.is_some())
        }

        #[cfg(all(
            test,
            feature = "native-linux-authentication-host-tests",
            feature = "native-linux-core-unlock-context-tests",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        pub(in super::super::super) fn fixture_cleanup_timely(&self) -> bool {
            self.cleanup
                .as_ref()
                .is_some_and(ProfileCleanup::completed_timely)
        }

        #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
        pub(in super::super::super) fn run_fixture<'s>(
            &'s mut self,
            local: &'s tokio::task::LocalSet,
            idle_timeout: std::time::Duration,
            source: (Connection, u32),
            request: Option<NativeRendererStartupRequestV1>,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 's {
            self.run_mode(
                local,
                idle_timeout,
                super::super::super::core_profiles::Source::Fixture {
                    connection: source.0,
                    uid: source.1,
                },
                request.map_or(RendererStartup::Automatic, RendererStartup::Requested),
            )
        }

        #[cfg(all(
            test,
            any(
                feature = "native-linux-gtk-profile-tests",
                all(
                    feature = "native-linux-core-unlock-composition-evidence",
                    feature = "native-linux-core-credential-composition-tests"
                )
            ),
            feature = "native-linux-renderer-startup-evidence"
        ))]
        pub(in super::super::super) fn run_peer_renderer_fixture<'s>(
            &'s mut self,
            local: &'s tokio::task::LocalSet,
            idle_timeout: std::time::Duration,
            source: (Connection, u32),
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 's {
            self.run_mode(
                local,
                idle_timeout,
                super::super::super::core_profiles::Source::Fixture {
                    connection: source.0,
                    uid: source.1,
                },
                RendererStartup::PeerPending,
            )
        }
    }

    #[cfg(all(test, feature = "native-linux-core-profile-attachment-evidence"))]
    async fn join_profile_bootstrap(
        controller: &mut Option<tokio::task::JoinHandle<()>>,
        source: &mut Option<tokio::task::JoinHandle<Result<()>>>,
        deadline: tokio::time::Instant,
    ) -> Result<()> {
        let mut joins = BootstrapJoins::default();
        let result = tokio::time::timeout_at(
            deadline,
            std::future::poll_fn(|cx| {
                if joins.poll(controller, source, cx) {
                    std::task::Poll::Ready(())
                } else {
                    std::task::Poll::Pending
                }
            }),
        )
        .await;
        if result.is_err() || joins.failed() || tokio::time::Instant::now() >= deadline {
            Err(NativeLogindErrorV1::CleanupUnconfirmed)
        } else {
            Ok(())
        }
    }

    #[cfg(all(test, feature = "native-linux-core-profile-attachment-evidence"))]
    mod cleanup_tests {
        use super::*;
        use std::{cell::Cell, rc::Rc, time::Duration};
        use tokio::{task::LocalSet, time::Instant};

        fn completed_failure(deadline: Instant) -> ProfileCleanup {
            ProfileCleanup {
                deadline,
                joins: BootstrapJoins::default(),
                child_reaped: true,
                child_failed: false,
                complete: Some(NativeProfileCleanupStateV1::CleanupFailed),
                completed_on_time: None,
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn failed_cleanup_does_not_hide_original_or_worker_deadlines() {
            // Classification/witness regression only, not actual-child evidence.
            // The old complete.is_some() observation accepts every case below.
            for (elapsed, worker_late, timely) in [
                (Duration::ZERO, false, true),
                (Duration::ZERO, true, false),
                (PROFILE_CLEANUP_LIMIT, false, false),
                (
                    PROFILE_CLEANUP_LIMIT + Duration::from_nanos(1),
                    false,
                    false,
                ),
            ] {
                let mut cleanup = completed_failure(Instant::now() + PROFILE_CLEANUP_LIMIT);
                assert!(cleanup.complete.is_some());
                assert!(
                    !cleanup.completed_timely(),
                    "unobserved timing proves nothing"
                );
                tokio::time::advance(elapsed).await;
                cleanup.record_completed_time(worker_late);
                assert_eq!(cleanup.completed_timely(), timely);
                assert_eq!(
                    cleanup.complete,
                    Some(NativeProfileCleanupStateV1::CleanupFailed)
                );
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn completed_cleanup_time_is_sticky_and_pending_is_not_completion() {
            for worker_late in [false, true] {
                let mut cleanup = completed_failure(Instant::now() + PROFILE_CLEANUP_LIMIT);
                cleanup.record_completed_time(worker_late);
                let first = cleanup.completed_on_time;
                tokio::time::advance(PROFILE_CLEANUP_LIMIT).await;
                cleanup.record_completed_time(false);
                assert_eq!(cleanup.completed_on_time, first);
                assert_eq!(cleanup.completed_timely(), !worker_late);
                // A timing witness alone cannot claim that pending resources
                // have joined. Native tests must still observe actual completion.
                cleanup.complete = None;
                assert!(!cleanup.completed_timely());
            }
        }

        struct Destroyed(Rc<Cell<bool>>);
        impl Drop for Destroyed {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn bootstrap_joins_wait_for_both_tasks_and_retire_handles_once() {
            LocalSet::new()
                .run_until(async {
                    let owner_gone = Rc::new(Cell::new(false));
                    let source_gone = Rc::new(Cell::new(false));
                    let owner_mark = Destroyed(owner_gone.clone());
                    let source_mark = Destroyed(source_gone.clone());
                    let mut owner = Some(tokio::task::spawn_local(async move {
                        let _mark = owner_mark;
                        std::future::pending::<()>().await;
                    }));
                    owner.as_ref().unwrap().abort();
                    let (release, held) = oneshot::channel();
                    let mut source = Some(tokio::task::spawn_local(async move {
                        let _mark = source_mark;
                        held.await.unwrap();
                        Ok(())
                    }));
                    let mut joining = Box::pin(join_profile_bootstrap(
                        &mut owner,
                        &mut source,
                        Instant::now() + Duration::from_secs(2),
                    ));
                    assert!(
                        std::future::poll_fn(|cx| {
                            std::task::Poll::Ready(joining.as_mut().poll(cx).is_pending())
                        })
                        .await
                    );
                    tokio::task::yield_now().await;
                    assert!(owner_gone.get());
                    assert!(!source_gone.get());
                    release.send(()).unwrap();
                    assert_eq!(joining.await, Ok(()));
                    assert!(owner_gone.get() && source_gone.get());
                    assert!(owner.is_none() && source.is_none());
                    assert_eq!(
                        join_profile_bootstrap(
                            &mut owner,
                            &mut source,
                            Instant::now() + Duration::from_secs(2),
                        )
                        .await,
                        Err(NativeLogindErrorV1::CleanupUnconfirmed)
                    );
                })
                .await;
        }

        #[tokio::test(flavor = "current_thread")]
        async fn bootstrap_join_rejects_panics_source_errors_and_missing_handles() {
            for case in [
                "owner-panic",
                "source-panic",
                "source-error",
                "source-abort",
                "owner-missing",
                "source-missing",
            ] {
                LocalSet::new()
                    .run_until(async {
                        let owner_gone = Rc::new(Cell::new(false));
                        let source_gone = Rc::new(Cell::new(false));
                        let owner_mark = Destroyed(owner_gone.clone());
                        let source_mark = Destroyed(source_gone.clone());
                        let mut owner = if case == "owner-missing" {
                            drop(owner_mark);
                            None
                        } else {
                            Some(tokio::task::spawn_local(async move {
                                let _mark = owner_mark;
                                assert_ne!(case, "owner-panic", "synthetic owner failure");
                            }))
                        };
                        let mut source = if case == "source-missing" {
                            drop(source_mark);
                            None
                        } else {
                            Some(tokio::task::spawn_local(async move {
                                let _mark = source_mark;
                                tokio::task::yield_now().await;
                                assert_ne!(case, "source-panic", "synthetic source failure");
                                if case == "source-error" {
                                    Err(NativeLogindErrorV1::SourceLost)
                                } else {
                                    Ok(())
                                }
                            }))
                        };
                        if case == "source-abort" {
                            source.as_ref().unwrap().abort();
                        }
                        assert_eq!(
                            join_profile_bootstrap(
                                &mut owner,
                                &mut source,
                                Instant::now() + Duration::from_secs(2),
                            )
                            .await,
                            Err(NativeLogindErrorV1::CleanupUnconfirmed),
                            "{case}"
                        );
                        assert!(owner_gone.get() && source_gone.get(), "{case}");
                        assert!(owner.is_none() && source.is_none(), "{case}");
                    })
                    .await;
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn bootstrap_join_timeout_and_cancellation_retain_unconfirmed_handles() {
            for cancel in [false, true] {
                LocalSet::new()
                    .run_until(async {
                        let source_gone = Rc::new(Cell::new(false));
                        let mark = Destroyed(source_gone.clone());
                        let mut owner = Some(tokio::task::spawn_local(async {}));
                        let mut source = Some(tokio::task::spawn_local(async move {
                            let _mark = mark;
                            std::future::pending::<Result<()>>().await
                        }));
                        let mut joining = Box::pin(join_profile_bootstrap(
                            &mut owner,
                            &mut source,
                            Instant::now() + Duration::from_millis(20),
                        ));
                        if cancel {
                            assert!(
                                std::future::poll_fn(|cx| {
                                    std::task::Poll::Ready(joining.as_mut().poll(cx).is_pending())
                                })
                                .await
                            );
                            drop(joining);
                        } else {
                            assert_eq!(joining.await, Err(NativeLogindErrorV1::CleanupUnconfirmed));
                        }
                        assert!(source.is_some());
                        assert!(!source_gone.get());
                        // A polled-complete owner is already retired. If it was
                        // not yet ready at cancellation, its handle remains joinable.
                        if let Some(owner) = owner.take() {
                            owner.await.unwrap();
                        }
                        let source = source.take().unwrap();
                        source.abort();
                        assert!(source.await.unwrap_err().is_cancelled());
                        assert!(source_gone.get());
                    })
                    .await;
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn bootstrap_join_rejects_ready_tasks_at_expired_deadline() {
            LocalSet::new()
                .run_until(async {
                    let mut owner = Some(tokio::task::spawn_local(async {}));
                    let mut source = Some(tokio::task::spawn_local(async { Ok(()) }));
                    tokio::task::yield_now().await;
                    assert!(owner.as_ref().unwrap().is_finished());
                    assert!(source.as_ref().unwrap().is_finished());
                    assert_eq!(
                        join_profile_bootstrap(&mut owner, &mut source, Instant::now(),).await,
                        Err(NativeLogindErrorV1::CleanupUnconfirmed)
                    );
                    // timeout_at polls a ready future first: the post-join deadline
                    // check must still refuse. Both handles were retired, not leaked.
                    assert!(owner.is_none() && source.is_none());
                })
                .await;
        }

        #[tokio::test(flavor = "current_thread")]
        async fn bootstrap_join_partial_observations_resume_in_both_orders() {
            for source_first in [false, true] {
                LocalSet::new()
                    .run_until(async {
                        let (release_owner, owner_wait) = oneshot::channel();
                        let (release_source, source_wait) = oneshot::channel();
                        let mut owner = Some(tokio::task::spawn_local(async move {
                            owner_wait.await.unwrap();
                        }));
                        let mut source = Some(tokio::task::spawn_local(async move {
                            source_wait.await.unwrap();
                            Ok(())
                        }));
                        let mut joins = BootstrapJoins::default();
                        let remaining = if source_first {
                            release_source.send(()).unwrap();
                            release_owner
                        } else {
                            release_owner.send(()).unwrap();
                            release_source
                        };
                        tokio::task::yield_now().await;
                        let done = std::future::poll_fn(|cx| {
                            std::task::Poll::Ready(joins.poll(&mut owner, &mut source, cx))
                        })
                        .await;
                        assert!(!done);
                        assert_eq!(source.is_none(), source_first);
                        assert_eq!(owner.is_none(), !source_first);
                        for _ in 0..3 {
                            assert!(
                                !std::future::poll_fn(|cx| std::task::Poll::Ready(joins.poll(
                                    &mut owner,
                                    &mut source,
                                    cx
                                )))
                                .await
                            );
                        }
                        remaining.send(()).unwrap();
                        tokio::task::yield_now().await;
                        assert!(
                            std::future::poll_fn(|cx| std::task::Poll::Ready(joins.poll(
                                &mut owner,
                                &mut source,
                                cx
                            )))
                            .await
                        );
                        assert!(!joins.failed());
                        assert!(source.is_none() && owner.is_none());
                        assert!(
                            std::future::poll_fn(|cx| std::task::Poll::Ready(joins.poll(
                                &mut owner,
                                &mut source,
                                cx
                            )))
                            .await
                        );
                    })
                    .await;
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn bootstrap_join_partial_failure_keeps_other_handle_and_never_recovers() {
            LocalSet::new()
                .run_until(async {
                    let (release, held) = oneshot::channel();
                    let mut owner = Some(tokio::task::spawn_local(async move {
                        held.await.unwrap();
                    }));
                    let mut source = Some(tokio::task::spawn_local(async {
                        Err(NativeLogindErrorV1::SourceLost)
                    }));
                    let mut joins = BootstrapJoins::default();
                    tokio::task::yield_now().await;
                    assert!(
                        !std::future::poll_fn(|cx| std::task::Poll::Ready(joins.poll(
                            &mut owner,
                            &mut source,
                            cx
                        )))
                        .await
                    );
                    assert!(joins.failed());
                    assert!(owner.is_some() && source.is_none());
                    release.send(()).unwrap();
                    tokio::task::yield_now().await;
                    assert!(
                        std::future::poll_fn(|cx| std::task::Poll::Ready(joins.poll(
                            &mut owner,
                            &mut source,
                            cx
                        )))
                        .await
                    );
                    assert!(joins.failed());
                    assert!(owner.is_none() && source.is_none());
                })
                .await;
        }
    }

    fn refused<T>() -> Result<T> {
        Err(NativeLogindErrorV1::SourceLost)
    }

    // Drop, error and cancellation revoke both sides without transferring or
    // discarding the caller's child cleanup handle. Checked reaping is separate.
    // Private/sealed-by-visibility implementation seam. Neither a renderer nor
    // another crate can introduce an arbitrary PID or replaceable process owner.
    trait ProcessOwner {
        fn observe(&mut self) -> Result<(UCred, OwnedFd)>;
        fn stop(&mut self);
    }
    impl ProcessOwner for LinuxClientChildV1 {
        fn observe(&mut self) -> Result<(UCred, OwnedFd)> {
            let credentials = self
                .peer_credentials()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            let fd = rustix::io::fcntl_dupfd_cloexec(
                self.process_event_fd()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?,
                3,
            )
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            if self
                .peer_credentials()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?
                != credentials
            {
                return refused();
            }
            Ok((credentials, fd))
        }
        fn stop(&mut self) {
            let _ = self.request_stop();
        }
    }
    #[cfg(feature = "native-linux-client-attachment-evidence")]
    impl ProcessOwner for LinuxClientAttachmentV1 {
        fn observe(&mut self) -> Result<(UCred, OwnedFd)> {
            self.process_observation()
                .map_err(|_| NativeLogindErrorV1::SourceLost)
        }
        fn stop(&mut self) {
            self.request_stop();
        }
    }

    struct Membership {
        revision: u64,
        epoch: u64,
        deadline: tokio::time::Instant,
        credentials: UCred,
        answer: oneshot::Receiver<Result<MembershipReply>>,
    }

    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AbandonmentObservation {
        DrainEarlier,
        WaitingFresh,
    }

    /// Private same-source state, never a public native or display permit.
    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    pub(in super::super::super) struct AttachmentMonitor {
        revision: u64,
        epoch: u64,
        pidfd: OwnedFd,
        query: Option<Membership>,
        recheck_at: tokio::time::Instant,
        admitted: bool,
        retiring: bool,
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        abandonment_observation: Option<AbandonmentObservation>,
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        context: Option<[u8; 32]>,
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        account: Option<super::super::account::SessionAccount>,
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    impl AttachmentMonitor {
        // Inactive descriptor-only shape for retained-job lifetime regressions.
        // It cannot admit an account and is never driven as a source observation.
        #[cfg(all(
            test,
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        pub(in super::super::super) fn fixture_inactive_authentication_monitor() -> Self {
            Self {
                revision: 0,
                epoch: 0,
                pidfd: std::fs::File::open("/dev/null").unwrap().into(),
                query: None,
                recheck_at: tokio::time::Instant::now(),
                admitted: false,
                retiring: false,
                abandonment_observation: None,
                context: None,
                account: None,
            }
        }
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        pub(in super::super::super) fn unlock_context(&self) -> Result<&[u8; 32]> {
            if !self.admitted || self.retiring {
                return refused();
            }
            self.context.as_ref().ok_or(NativeLogindErrorV1::SourceLost)
        }

        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        pub(in super::super::super) fn unlock_account(
            &self,
        ) -> Result<super::super::account::SessionAccount> {
            self.unlock_context()?;
            self.account.ok_or(NativeLogindErrorV1::SourceLost)
        }

        // A narrowing barrier on this original monitor. Finish any old query,
        // then start one new observation; never reset admitted identity or clocks.
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        pub(in super::super::super) fn begin_abandonment_observation(&mut self) -> Result<()> {
            if !self.admitted || self.retiring || self.abandonment_observation.is_some() {
                return refused();
            }
            self.abandonment_observation = Some(AbandonmentObservation::DrainEarlier);
            Ok(())
        }

        // Identity check only for a cancelled completed unlock being retired.
        // Never exposes a live context/account or authorizes authentication.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super::super) fn matches_retiring_unlock(
            &self,
            context: &[u8; 32],
            account: super::super::account::SessionAccount,
        ) -> bool {
            self.retiring
                && self.admitted
                && self.context.as_ref() == Some(context)
                && self.account == Some(account)
        }

        // Stop enqueueing refreshes. An outstanding reply is consumed under its
        // original fences while the owner epoch stays live. If the owner closes
        // during this exact retirement, the terminal cleanup path discards the
        // old reply without using it as a membership observation.
        pub(in super::super::super) fn retire(&mut self) {
            self.retiring = true;
        }
        pub(in super::super::super) fn is_retired(&self) -> bool {
            self.retiring && self.admitted && self.query.is_none()
        }
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    impl NativeLogindGuardV1 {
        // The completed unlock was canceled by the exact encrypted-core
        // transition. Close only its outstanding monitor query before the
        // sender is aborted and the owner can publish a newer epoch. The old
        // answer is discarded, never consumed as membership authority.
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        pub(in super::super::super) fn cancel_retiring_unlock_query(
            &mut self,
            attachment: &mut LinuxClientAttachmentV1,
            monitor: &mut AttachmentMonitor,
        ) -> Result<()> {
            if !monitor.retiring || !monitor.admitted {
                return refused();
            }
            let revision = monitor.revision;
            let epoch = monitor.epoch;
            let binding = |guard: &Self| {
                if guard.status.borrow().epoch == epoch {
                    guard.current_binding(revision, epoch)
                } else {
                    guard.retiring_binding(revision, epoch)
                }
            };
            binding(self)?;
            let original_pid = fd_pid(&monitor.pidfd)?;
            let (credentials, _) = attachment.observe()?;
            if credentials.pid.as_raw_nonzero().get().unsigned_abs() != original_pid
                || monitor
                    .query
                    .as_ref()
                    .is_some_and(|query| query.credentials != credentials)
            {
                return refused();
            }
            monitor.query = None;
            binding(self)?;
            if fd_pid(&monitor.pidfd)? != original_pid || attachment.observe()?.0 != credentials {
                return refused();
            }
            Ok(())
        }

        pub(in super::super::super) fn begin_attachment_monitor(
            &mut self,
            attachment: &mut LinuxClientAttachmentV1,
        ) -> Result<AttachmentMonitor> {
            let revision = self.observer.sender.borrow().revision;
            let epoch = self.status.borrow().epoch;
            self.initial_attachment_binding(revision, epoch)?;
            let (_, pidfd) = attachment.observe()?;
            let query = self.begin_membership(attachment)?;
            if query.revision != revision || query.epoch != epoch {
                return refused();
            }
            Ok(AttachmentMonitor {
                revision,
                epoch,
                pidfd,
                query: Some(query),
                recheck_at: tokio::time::Instant::now(),
                admitted: false,
                retiring: false,
                #[cfg(all(
                    feature = "native-linux-authentication-host-evidence",
                    feature = "native-linux-contact-ceremony-prompt-evidence"
                ))]
                abandonment_observation: None,
                #[cfg(feature = "native-linux-core-unlock-context-evidence")]
                context: None,
                #[cfg(feature = "native-linux-core-unlock-context-evidence")]
                account: None,
            })
        }

        pub(in super::super::super) fn poll_attachment_monitor(
            &mut self,
            attachment: &mut LinuxClientAttachmentV1,
            monitor: &mut AttachmentMonitor,
        ) -> Result<bool> {
            if monitor.retiring && monitor.admitted && self.status.borrow().epoch != monitor.epoch {
                // The canceled sender may advance its owner's epoch after the
                // core has already sealed the selected profile. The old query
                // cannot authorize anything in that epoch. Keep the original
                // source and child identity, then discard its answer so detach
                // can finish without accepting a stale membership reply.
                self.retiring_binding(monitor.revision, monitor.epoch)?;
                let original_pid = fd_pid(&monitor.pidfd)?;
                let (credentials, _) = attachment.observe()?;
                if credentials.pid.as_raw_nonzero().get().unsigned_abs() != original_pid
                    || monitor
                        .query
                        .as_ref()
                        .is_some_and(|query| query.credentials != credentials)
                {
                    return refused();
                }
                monitor.query = None;
                #[cfg(all(
                    feature = "native-linux-authentication-host-evidence",
                    feature = "native-linux-contact-ceremony-prompt-evidence"
                ))]
                if monitor.abandonment_observation.is_some() {
                    return Ok(false);
                }
                self.retiring_binding(monitor.revision, monitor.epoch)?;
                if fd_pid(&monitor.pidfd)? != original_pid || attachment.observe()?.0 != credentials
                {
                    return refused();
                }
                return Ok(true);
            }
            if monitor.admitted {
                self.current_binding(monitor.revision, monitor.epoch)?;
            } else {
                self.initial_attachment_binding(monitor.revision, monitor.epoch)?;
            }
            fd_pid(&monitor.pidfd)?;
            attachment.observe()?;
            if let Some(query) = monitor.query.as_mut() {
                if tokio::time::Instant::now() >= query.deadline {
                    return refused();
                }
                match query.answer.try_recv() {
                    Ok(reply) => {
                        let reply = reply?;
                        self.finish_membership(attachment, query, reply)?;
                        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
                        {
                            let account = reply.account.ok_or(NativeLogindErrorV1::SourceLost)?;
                            if reply.context == [0; 32]
                                || monitor.context.is_some_and(|old| old != reply.context)
                                || !account.matches_uid(query.credentials.uid.as_raw())
                                || monitor.account.is_some_and(|old| old != account)
                            {
                                return refused();
                            }
                            monitor.context = Some(reply.context);
                            monitor.account = Some(account);
                        }
                        monitor.query = None;
                        #[cfg(all(
                            feature = "native-linux-authentication-host-evidence",
                            feature = "native-linux-contact-ceremony-prompt-evidence"
                        ))]
                        if monitor.abandonment_observation
                            == Some(AbandonmentObservation::WaitingFresh)
                        {
                            monitor.abandonment_observation = None;
                        }
                        monitor.admitted = true;
                        monitor.recheck_at =
                            tokio::time::Instant::now() + std::time::Duration::from_millis(250);
                    }
                    Err(oneshot::error::TryRecvError::Empty) => (),
                    Err(oneshot::error::TryRecvError::Closed) => return refused(),
                }
            }
            if monitor.admitted {
                self.current_binding(monitor.revision, monitor.epoch)?;
                let recheck = tokio::time::Instant::now() >= monitor.recheck_at;
                #[cfg(all(
                    feature = "native-linux-authentication-host-evidence",
                    feature = "native-linux-contact-ceremony-prompt-evidence"
                ))]
                let recheck = recheck
                    || monitor.abandonment_observation
                        == Some(AbandonmentObservation::DrainEarlier);
                if !monitor.retiring && monitor.query.is_none() && recheck {
                    let query = self.begin_membership(attachment)?;
                    if query.revision != monitor.revision || query.epoch != monitor.epoch {
                        return refused();
                    }
                    monitor.query = Some(query);
                    #[cfg(all(
                        feature = "native-linux-authentication-host-evidence",
                        feature = "native-linux-contact-ceremony-prompt-evidence"
                    ))]
                    if monitor.abandonment_observation == Some(AbandonmentObservation::DrainEarlier)
                    {
                        monitor.abandonment_observation =
                            Some(AbandonmentObservation::WaitingFresh);
                    }
                }
            }
            fd_pid(&monitor.pidfd)?;
            attachment.observe()?;
            if monitor.admitted {
                self.current_binding(monitor.revision, monitor.epoch)?;
            } else {
                self.initial_attachment_binding(monitor.revision, monitor.epoch)?;
            }
            #[cfg(all(
                feature = "native-linux-authentication-host-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            if monitor.abandonment_observation.is_some() {
                return Ok(false);
            }
            Ok(monitor.admitted)
        }
    }

    struct Pending<'a, T: ProcessOwner> {
        guard: &'a mut NativeLogindGuardV1,
        child: &'a mut T,
        armed: bool,
    }

    #[cfg(feature = "native-linux-client-attachment-evidence")]
    struct AttachmentDrive<'a> {
        pending: Pending<'a, LinuxClientAttachmentV1>,
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        profiles: Option<super::super::super::attached_profiles::AttachedProfiles<'a>>,
    }
    #[cfg(feature = "native-linux-client-attachment-evidence")]
    impl Drop for AttachmentDrive<'_> {
        fn drop(&mut self) {
            // Explicitly close core/tokens BEFORE any native work destructor,
            // including unpolled cancellation. Child reaping stays caller-owned.
            self.pending.child.stop();
        }
    }
    impl<T: ProcessOwner> Drop for Pending<'_, T> {
        fn drop(&mut self) {
            if self.armed {
                self.guard.observer.observe(Observed::SourceLost);
                if let Some(stop) = self.guard.stop.take() {
                    let _ = stop.send(());
                }
                self.child.stop();
            }
        }
    }

    #[cfg(feature = "native-linux-client-attachment-evidence")]
    fn attachment_binding(
        pending: &mut Pending<'_, LinuxClientAttachmentV1>,
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")] profiles: Option<
            &mut super::super::super::attached_profiles::AttachedProfiles<'_>,
        >,
        revision: u64,
        epoch: u64,
    ) -> Result<bool> {
        if pending.guard.current_binding(revision, epoch).is_ok() {
            return Ok(false);
        }
        #[cfg(all(
            feature = "native-linux-core-profile-attachment-evidence",
            feature = "native-linux-core-unlock-composition-evidence"
        ))]
        {
            let profiles = profiles.ok_or(NativeLogindErrorV1::SourceLost)?;
            pending.guard.retiring_binding(revision, epoch)?;
            profiles
                .check_retiring_terminal(pending.child)
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            pending.guard.retiring_binding(revision, epoch)?;
            pending.child.observe()?;
            Ok(true)
        }
        #[cfg(not(all(
            feature = "native-linux-core-profile-attachment-evidence",
            feature = "native-linux-core-unlock-composition-evidence"
        )))]
        {
            #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
            let _ = profiles;
            refused()
        }
    }

    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
    fn detached_attachment_binding(
        pending: &mut Pending<'_, LinuxClientAttachmentV1>,
        profiles: &super::super::super::attached_profiles::AttachedProfiles<'_>,
        revision: u64,
        epoch: u64,
    ) -> Result<bool> {
        if pending.guard.current_binding(revision, epoch).is_ok() {
            return Ok(false);
        }
        pending.guard.retiring_binding(revision, epoch)?;
        profiles.require_detached()?;
        if !pending
            .child
            .is_profile_retiring()
            .map_err(|_| NativeLogindErrorV1::SourceLost)?
        {
            return refused();
        }
        pending.child.observe()?;
        pending.guard.retiring_binding(revision, epoch)?;
        Ok(true)
    }

    impl NativeLogindGuardV1 {
        fn client_owner_live(&self) -> bool {
            self.status.has_changed().is_ok()
                && self.owner.upgrade().is_some_and(|owner| !owner.is_closed())
        }

        fn current_binding(&self, revision: u64, epoch: u64) -> Result<()> {
            let observation = *self.observer.sender.borrow();
            let status = *self.status.borrow();
            if self.stop.is_none()
                || self
                    .task
                    .as_ref()
                    .is_none_or(tokio::task::JoinHandle::is_finished)
                || !self.client_owner_live()
                || observation.value != Observed::Active
                || observation.revision != revision
                || status.revision != revision
                || status.epoch != epoch
                || status
                    .idle_deadline
                    .is_some_and(|idle| tokio::time::Instant::now() >= idle)
            {
                return refused();
            }
            Ok(())
        }

        // Terminal bookkeeping only. A retired encrypted-core intent must
        // separately authorize use of this path; it is never a live membership
        // or native command permit.
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        fn retiring_binding(&self, revision: u64, old_epoch: u64) -> Result<()> {
            let observation = *self.observer.sender.borrow();
            let status = *self.status.borrow();
            if self.stop.is_none()
                || self
                    .task
                    .as_ref()
                    .is_none_or(tokio::task::JoinHandle::is_finished)
                || !self.client_owner_live()
                || observation.value != Observed::Active
                || observation.revision != revision
                || status.revision != revision
                || status.epoch <= old_epoch
                || !matches!(
                    status.state,
                    FirstDeviceUnlockStateV1::Locked | FirstDeviceUnlockStateV1::Fenced
                )
                || status.idle_deadline.is_some()
            {
                return refused();
            }
            Ok(())
        }

        fn begin_membership(&mut self, child: &mut impl ProcessOwner) -> Result<Membership> {
            let deadline = tokio::time::Instant::now() + CALL_LIMIT * 3;
            let revision = self.observer.sender.borrow().revision;
            let epoch = self.status.borrow().epoch;
            // Active can precede its owner-status acknowledgement at startup.
            // Permit that lag only at enqueue; reply production/consumption
            // retain their exact revision/epoch acknowledgement fences.
            if self.stop.is_none()
                || self
                    .task
                    .as_ref()
                    .is_none_or(tokio::task::JoinHandle::is_finished)
                || !self.client_owner_live()
                || self.observer.sender.borrow().value != Observed::Active
            {
                return refused();
            }
            let (credentials, pidfd) = child.observe()?;
            let (answer, answered) = oneshot::channel();
            self.client
                .try_send(Query {
                    revision,
                    epoch,
                    deadline,
                    answer,
                    pid: credentials.pid.as_raw_nonzero().get().unsigned_abs(),
                    uid: credentials.uid.as_raw(),
                    pidfd,
                })
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
            super::super::super::attached_profiles::record_membership_query();
            Ok(Membership {
                revision,
                epoch,
                deadline,
                credentials,
                answer: answered,
            })
        }

        fn finish_membership(
            &self,
            child: &mut impl ProcessOwner,
            query: &Membership,
            reply: MembershipReply,
        ) -> Result<()> {
            self.current_binding(query.revision, query.epoch)?;
            if reply.revision != query.revision
                || child.observe()?.0 != query.credentials
                || tokio::time::Instant::now() >= query.deadline
            {
                return refused();
            }
            self.current_binding(query.revision, query.epoch)
        }

        /// Check an owned live child's membership in this adapter's exact session.
        ///
        /// No renderer PID, session name, environment selector or permission
        /// Boolean is accepted. A bounded query uses the very same connection,
        /// privileged login1 owner, immutable session incarnation and event stream
        /// as this guard's lifecycle controller. Kernel process descriptors and
        /// procfs namespace observations prevent numeric-PID namespace guessing.
        /// Bus implementations without authenticated `ProcessFD` support refuse.
        ///
        /// Success is a point-in-time membership observation, NOT permission to
        /// unlock, reveal messages or dispatch native commands. It does not prove
        /// that the child renders a GUI or owns a display/compositor connection.
        /// Keep driving the adapter/child lifetime and revalidate at future joins.
        /// This does not attest installed code, capabilities, descendant policy,
        /// human presence, or safety against trusted-OS/same-UID compromise.
        ///
        /// # Errors
        /// Any uncertainty, cancellation, child death, inactive/changed session,
        /// query failure or source loss fences this guard and requests child stop.
        /// The caller retains its child owner and must drive checked cleanup.
        pub async fn check_owned_client(&mut self, child: &mut LinuxClientChildV1) -> Result<()> {
            self.check_process_owner(child).await
        }

        // Fixed creation source observation. The actual host owns the child;
        // callers cannot nominate a PID, account, source epoch or successful reply.
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        pub(in crate::integration_evidence) async fn observe_creation_host(
            &mut self,
            host: &mut crate::integration_evidence::NativeAuthenticationHostV1,
            desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
        ) -> Result<(
            ([u8; 32], u32, zeroize::Zeroizing<String>),
            impl Fn() -> Result<()> + use<>,
        )> {
            let child = host
                .creation_child(desktop)
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            let mut pending = Pending {
                guard: self,
                child,
                armed: true,
            };
            let mut query = pending.guard.begin_membership(pending.child)?;
            let reply = tokio::time::timeout_at(query.deadline, &mut query.answer)
                .await
                .map_err(|_| NativeLogindErrorV1::SourceLost)?
                .map_err(|_| NativeLogindErrorV1::SourceLost)??;
            pending
                .guard
                .finish_membership(pending.child, &query, reply)?;
            let account = reply.account.ok_or(NativeLogindErrorV1::SourceLost)?;
            if reply.context == [0; 32] {
                return refused();
            }
            let result = (
                reply.context,
                account.uid(),
                zeroize::Zeroizing::new(account.username()?.to_owned()),
            );
            pending.guard.current_binding(query.revision, query.epoch)?;
            // Fixed native read-only fence, not a caller-supplied provider. It
            // keeps neither the controller nor source task alive and cannot
            // refresh membership; it detects loss at every native future poll.
            let observation = pending.guard.observer.sender.clone();
            let status = pending.guard.status.clone();
            let owner = pending.guard.owner.clone();
            let task = pending
                .guard
                .task
                .as_ref()
                .ok_or(NativeLogindErrorV1::SourceLost)?
                .abort_handle();
            let (credentials, pidfd) = pending.child.observe()?;
            if credentials != query.credentials {
                return refused();
            }
            let revision = query.revision;
            let epoch = query.epoch;
            let fence = move || {
                let observation = *observation.borrow();
                let current = *status.borrow();
                if task.is_finished()
                    || status.has_changed().is_err()
                    || owner.upgrade().is_none_or(|owner| owner.is_closed())
                    || observation.value != Observed::Active
                    || observation.revision != revision
                    || current.revision != revision
                    || current.epoch != epoch
                    || current
                        .idle_deadline
                        .is_some_and(|idle| tokio::time::Instant::now() >= idle)
                    || fd_pid(&pidfd)? != credentials.pid.as_raw_nonzero().get().unsigned_abs()
                {
                    return refused();
                }
                Ok(())
            };
            fence()?;
            pending.armed = false;
            Ok((result, fence))
        }

        async fn check_process_owner(&mut self, child: &mut impl ProcessOwner) -> Result<()> {
            let mut pending = Pending {
                guard: self,
                child,
                armed: true,
            };
            let mut query = pending.guard.begin_membership(pending.child)?;
            let revision = tokio::time::timeout_at(query.deadline, &mut query.answer)
                .await
                .map_err(|_| NativeLogindErrorV1::SourceLost)?
                .map_err(|_| NativeLogindErrorV1::SourceLost)??;
            pending
                .guard
                .finish_membership(pending.child, &query, revision)?;
            pending.armed = false;
            Ok(())
        }

        /// Continuously supervise the owned child and this exact lifecycle binding.
        ///
        /// Drive this future alongside the application's encrypted protocol work
        /// on the same running `LocalSet`. After initial membership validation,
        /// wait 250 ms between completed membership checks and check process/
        /// owner loss at most 50 ms apart while scheduled, including during
        /// later queries.
        /// Watch notifications also interrupt on observation or epoch changes.
        /// These are cooperative polling intervals, not real-time guarantees.
        ///
        /// The future never returns a success or grants native authority. Its
        /// error or cancellation revokes the source and requests child stop;
        /// the caller still owns the child and must drive checked reaping, guard
        /// shutdown and protocol/view disposal. Locked/idle/sleeping sessions
        /// terminate this attachment, rather than silently resuming it.
        /// No TLS association, renderer, display, bootstrap or fresh-human
        /// authorization is established by this supervisor.
        ///
        /// # Errors
        /// Reports source loss on any membership, lifetime, revocation or
        /// deadline uncertainty. The owning `LocalSet` and its timer must run.
        pub async fn supervise_owned_client(
            &mut self,
            child: &mut LinuxClientChildV1,
        ) -> Result<core::convert::Infallible> {
            let pending = Pending {
                guard: self,
                child,
                armed: true,
            };
            let mut observations = pending.guard.observer.sender.subscribe();
            let mut status = pending.guard.status.clone();
            let owner = pending.guard.owner.clone();
            let initial = *observations.borrow();
            let epoch = status.borrow().epoch;
            // Pin before the first await as well: a completed initial check
            // must not silently establish a newer lifecycle attachment.
            pending.guard.check_owned_client(pending.child).await?;
            let fd = rustix::io::fcntl_dupfd_cloexec(
                pending
                    .child
                    .process_event_fd()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?,
                3,
            )
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            let interrupted = async move {
                loop {
                    let current = *observations.borrow();
                    let current_status = *status.borrow();
                    if current.value != Observed::Active
                        || current.revision != initial.revision
                        || current_status.revision != initial.revision
                        || current_status.epoch != epoch
                        || observations.has_changed().is_err()
                        || status.has_changed().is_err()
                        || owner.upgrade().is_none_or(|owner| owner.is_closed())
                        || current_status
                            .idle_deadline
                            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
                        || fd_pid(&fd).is_err()
                    {
                        return NativeLogindErrorV1::SourceLost;
                    }
                    tokio::select! {
                        biased;
                        _ = observations.changed() => (),
                        _ = status.changed() => (),
                        () = tokio::time::sleep(std::time::Duration::from_millis(50)) => (),
                    }
                }
            };
            tokio::pin!(interrupted);
            loop {
                tokio::select! {
                    biased;
                    error = &mut interrupted => return Err(error),
                    () = tokio::time::sleep(std::time::Duration::from_millis(250)) => (),
                }
                tokio::select! {
                    biased;
                    error = &mut interrupted => return Err(error),
                    result = pending.guard.check_owned_client(pending.child) => result?,
                }
            }
        }
    }

    #[cfg(feature = "native-linux-client-attachment-evidence")]
    impl NativeLogindGuardV1 {
        fn initial_attachment_binding(&self, revision: u64, epoch: u64) -> Result<()> {
            let observation = *self.observer.sender.borrow();
            let status = *self.status.borrow();
            // Initial Active may precede its controller acknowledgement. Permit
            // only that lag while waiting, never a new observation/epoch. The
            // existing finish_membership still requires exact acknowledgement.
            if self.stop.is_none()
                || self
                    .task
                    .as_ref()
                    .is_none_or(tokio::task::JoinHandle::is_finished)
                || !self.client_owner_live()
                || observation.value != Observed::Active
                || observation.revision != revision
                || status.revision > revision
                || status.epoch != epoch
                || status
                    .idle_deadline
                    .is_some_and(|idle| tokio::time::Instant::now() >= idle)
            {
                return refused();
            }
            Ok(())
        }

        async fn initial_attachment_membership(
            &mut self,
            attachment: &mut LinuxClientAttachmentV1,
            revision: u64,
            epoch: u64,
            startup: &RendererStartup,
        ) -> Result<()> {
            let mut observations = self.observer.sender.subscribe();
            let mut status = self.status.clone();
            self.initial_attachment_binding(revision, epoch)?;
            let mut query = self.begin_membership(attachment)?;
            if query.revision != revision || query.epoch != epoch {
                return refused();
            }
            loop {
                self.initial_attachment_binding(revision, epoch)?;
                startup.check_requester()?;
                // Check the ORIGINAL attachment clock and live child, but do
                // not poll protocol/bootstrap while membership is unvalidated.
                attachment
                    .require_unstarted()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                if tokio::time::Instant::now() >= query.deadline {
                    return refused();
                }
                tokio::select! {
                    biased;
                    changed = observations.changed() => {
                        changed.map_err(|_| NativeLogindErrorV1::SourceLost)?;
                    }
                    changed = status.changed() => {
                        changed.map_err(|_| NativeLogindErrorV1::SourceLost)?;
                    }
                    answer = &mut query.answer => {
                        let reply = answer.map_err(|_| NativeLogindErrorV1::SourceLost)??;
                        attachment.require_unstarted().map_err(|_| NativeLogindErrorV1::SourceLost)?;
                        return self.finish_membership(attachment, &query, reply);
                    }
                    () = tokio::time::sleep(std::time::Duration::from_millis(5)) => (),
                }
            }
        }

        /// Drive one exact encrypted attachment and its current lifecycle binding.
        ///
        /// Initial membership is checked before any bootstrap/protocol work.
        /// While that query is pending, independent non-protocol checks retain
        /// the original attachment deadline, child lifetime and lifecycle epoch;
        /// a longer membership allowance cannot postpone observed startup expiry.
        /// Later bounded membership queries run alongside nonblocking protocol
        /// progress. Each driven step checks the original revision/epoch,
        /// controller/source/child lifetime and idle expiry before and after it.
        /// The five-millisecond timer is cooperative, not a real-time guarantee;
        /// the owning `LocalSet` and timer must keep running. No task is spawned.
        ///
        /// This future never succeeds or creates native authority. Error or
        /// cancellation revokes this source and closes the attachment's local
        /// protocol/views/storage before requesting its child stop. The caller
        /// retains both owners for checked child reaping and guard shutdown.
        /// No child/core replacement, renderer PID, profile, private key or
        /// fresh-human permission enters through this API. An actual GUI/display,
        /// installed peer/parent provenance and native dispatch remain unadmitted.
        ///
        /// # Errors
        /// Any source, lifecycle, clock, membership, child or protocol uncertainty
        /// terminates the attachment; resume cannot resurrect its old binding.
        pub fn drive_owned_attachment<'a>(
            &'a mut self,
            attachment: &'a mut LinuxClientAttachmentV1,
        ) -> impl std::future::Future<Output = Result<core::convert::Infallible>> + 'a {
            self.drive_attachment(attachment, RendererStartup::Automatic)
        }

        /// Join trusted renderer-setup reporting to the same continuous supervisor.
        ///
        /// Pass a fresh request from `NativeRendererStartupRequestV1::channel`.
        /// This method defers the ORIGINAL attachment deadline before membership;
        /// do not manually defer or otherwise advance the attachment beforehand.
        /// Only after membership and encrypted-core checks is a fresh one-shot
        /// notification issued. Its report is consumed under current lifecycle,
        /// child, core/storage and original-clock checks. Completion retires only
        /// that startup deadline; it never ends supervision or admits native work.
        ///
        /// The trusted embedding must independently observe the SAME renderer.
        /// This in-process rendezvous is not display authentication, a peer/API
        /// message, acknowledgement or production permission. Never run blocking
        /// GTK initialization on this driver's `LocalSet`; both must keep progressing.
        /// No arbitrary caller Future/closure is executed by the driver.
        /// # Errors
        /// Requester/notification loss, expiry and any ordinary supervision fault
        /// revoke the source and stop the retained child. Even an unpolled future's
        /// Drop retains the same cancellation fence. Checked cleanup stays owned.
        pub fn drive_owned_attachment_with_renderer_startup<'a>(
            &'a mut self,
            attachment: &'a mut LinuxClientAttachmentV1,
            request: NativeRendererStartupRequestV1,
        ) -> impl std::future::Future<Output = Result<core::convert::Infallible>> + 'a {
            self.drive_attachment(attachment, RendererStartup::Requested(request))
        }

        /// Select the exact child's encrypted public-setup exchange before driving.
        /// No caller readiness result, suite fallback or renewed clock is accepted.
        /// The Report is not human/display/native-operation authorization.
        /// # Errors
        /// Same lifetime, source, cancellation and cleanup refusals as
        /// `drive_owned_attachment`, plus mixed or invalid renderer-suite input.
        #[cfg(feature = "native-linux-renderer-startup-evidence")]
        pub fn drive_owned_attachment_with_peer_renderer_startup<'a>(
            &'a mut self,
            attachment: &'a mut LinuxClientAttachmentV1,
        ) -> impl std::future::Future<Output = Result<core::convert::Infallible>> + 'a {
            self.drive_attachment(attachment, RendererStartup::PeerPending)
        }

        fn drive_attachment<'a>(
            &'a mut self,
            attachment: &'a mut LinuxClientAttachmentV1,
            startup: RendererStartup,
        ) -> impl std::future::Future<Output = Result<core::convert::Infallible>> + 'a {
            let drive = self.drive_attachment_mode(
                attachment,
                startup,
                #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                None,
            );
            // Construct the armed owner before the async wrapper, so unpolled
            // cancellation retains the original core-first cleanup fence.
            async move { drive.await.and_then(|_| refused()) }
        }

        /// Drive exact-reference locked profile selection with the actual child.
        ///
        /// Requires `LinuxClientAttachmentV1::start_with_profile_handoff` and a
        /// live pre-selection guard. This guard continuously supervises the child
        /// across switches. Each selected profile starts its own fixed-system
        /// source and checks this SAME owned child before success is published.
        /// No profile name, PID, provider, native-state result or permission enters.
        /// Default launchers remain diagnostic-only. This is not display/human
        /// admission, unlock permission, production readiness or a cleanup receipt.
        /// Completed Detach, exact ACK, fully written output and checked exit zero
        /// return `ClientProfileExitV1`. New membership refreshes retire only after
        /// input is sealed; any outstanding query finishes before final output.
        /// Source revision/epoch/lock/sleep/idle and the original core deadline
        /// remain checked through exit. Guard/controller joins remain caller-owned.
        /// # Errors
        /// Any source/child/profile/clock uncertainty closes the attachment.
        /// Cancellation (even before polling) does too. Retain and drive checked
        /// child reaping, guard shutdown and the owning `LocalSet` afterward.
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        pub fn drive_owned_profile_attachment<'a>(
            &'a mut self,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            use super::super::super::{attached_profiles::AttachedProfiles, core_profiles::Source};
            self.drive_attachment_mode(
                attachment,
                RendererStartup::Automatic,
                Some(AttachedProfiles::new(local, idle_timeout, Source::System)),
            )
        }

        /// Add the typed, original-deadline renderer rendezvous to profile driving.
        /// Its report still grants no display or native authority; all constraints
        /// of `drive_owned_profile_attachment` and the ordinary startup API apply.
        /// # Errors
        /// Any supervision/startup fault or cancellation revokes the attachment.
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        pub fn drive_owned_profile_attachment_with_renderer_startup<'a>(
            &'a mut self,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
            request: NativeRendererStartupRequestV1,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            use super::super::super::{attached_profiles::AttachedProfiles, core_profiles::Source};
            self.drive_attachment_mode(
                attachment,
                RendererStartup::Requested(request),
                Some(AttachedProfiles::new(local, idle_timeout, Source::System)),
            )
        }

        /// Retain the exact bootstrap owners and child outside borrowed run futures.
        /// Construction grants no source/native authority; `run` checks the exact
        /// locked controller channel before application driving. Drop closes the
        /// core before worker cancellation, but only a driven cleanup wait joins.
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        pub fn retain_profile_supervisor(
            self,
            controller: NativeLifecycleControllerV1,
            attachment: &mut LinuxClientAttachmentV1,
        ) -> NativeProfileSupervisorV1<'_> {
            NativeProfileSupervisorV1 {
                attachment,
                guard: self,
                controller,
                started: false,
                cleanup: None,
                selected: SelectedRetirement::new(),
                profile_roles: None,
                #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                private_revocation_delivery: None,
                #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                private_revocation_reception: None,
                recovery_handoff: None,
                completed_recovery: None,
                #[cfg(all(
                    feature = "native-linux-core-unlock-composition-evidence",
                    feature = "native-linux-contact-ceremony-prompt-evidence"
                ))]
                contact_prompt: super::super::super::contact_supervision::ContactOwner::default(),
                #[cfg(all(
                    feature = "native-linux-core-unlock-context-evidence",
                    feature = "native-linux-authentication-prompt-evidence"
                ))]
                prompt: super::super::super::unlock_prompt::PromptOwner::default(),
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                unlock_desktop: None,
                #[cfg(all(
                    feature = "native-linux-authentication-host-evidence",
                    feature = "native-linux-core-unlock-composition-evidence"
                ))]
                credential_host: super::super::super::credential_host::HostOwner::default(),
            }
        }

        /// Consume this guard and its exact locked bootstrap controller, supervise
        /// the profile child, then join bootstrap and selected workers before success.
        ///
        /// The private controller channel must match before application driving.
        /// Existing source/child/profile/startup and epilogue checks are unchanged.
        /// After driving ends, core closure precedes source revocation and owner
        /// cancellation. Bootstrap joins use the first stop's five-second budget;
        /// selected joins also preserve any earlier detach deadline. Source/inhibitor
        /// cleanup must succeed and owner panic is not success.
        ///
        /// A successful result includes the existing checked child exit and joined
        /// bootstrap/selected task destruction, not display admission, GUI `Quiesced`,
        /// descendant cleanup, physical erasure or production permission. On error
        /// or cancellation retain the attachment for checked child reaping and keep
        /// driving the `LocalSet` for cooperative source cleanup. Even never-polled
        /// cancellation closes the core first; Drop cannot acknowledge task joins.
        /// Use `retain_profile_supervisor` instead when cleanup observation must
        /// survive cancellation of the run future.
        /// # Errors
        /// Refuses mismatched/stopped/unlocked owners, ordinary supervision faults,
        /// missing worker handles, worker failure and overdue/unconfirmed cleanup.
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        pub fn drive_owned_profile_attachment_and_shutdown<'a>(
            self,
            controller: NativeLifecycleControllerV1,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            self.drive_profile_and_shutdown_mode(
                controller,
                local,
                attachment,
                idle_timeout,
                super::super::super::core_profiles::Source::System,
                RendererStartup::Automatic,
            )
        }

        /// Composed shutdown with the same typed renderer-startup rendezvous and
        /// original startup deadline as the borrowed profile driver.
        /// All ownership, cleanup and cancellation constraints of
        /// `drive_owned_profile_attachment_and_shutdown` apply.
        /// # Errors
        /// Refuses any startup, supervision, owner-match or checked-cleanup failure.
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        pub fn drive_owned_profile_attachment_with_renderer_startup_and_shutdown<'a>(
            self,
            controller: NativeLifecycleControllerV1,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
            request: NativeRendererStartupRequestV1,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            self.drive_profile_and_shutdown_mode(
                controller,
                local,
                attachment,
                idle_timeout,
                super::super::super::core_profiles::Source::System,
                RendererStartup::Requested(request),
            )
        }

        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        fn drive_profile_and_shutdown_mode<'a>(
            self,
            controller: NativeLifecycleControllerV1,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
            source: super::super::super::core_profiles::Source,
            startup: RendererStartup,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            let mut owned = self.retain_profile_supervisor(controller, attachment);
            async move { owned.run_mode(local, idle_timeout, source, startup).await }
        }

        #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
        pub(in super::super::super) fn drive_profile_shutdown_fixture<'a>(
            self,
            controller: NativeLifecycleControllerV1,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
            source: (Connection, u32),
            request: Option<NativeRendererStartupRequestV1>,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            self.drive_profile_and_shutdown_mode(
                controller,
                local,
                attachment,
                idle_timeout,
                super::super::super::core_profiles::Source::Fixture {
                    connection: source.0,
                    uid: source.1,
                },
                request.map_or(RendererStartup::Automatic, RendererStartup::Requested),
            )
        }

        #[cfg(all(
            test,
            feature = "native-linux-gtk-profile-tests",
            feature = "native-linux-renderer-startup-evidence"
        ))]
        pub(in super::super::super) fn drive_profile_peer_shutdown_fixture<'a>(
            self,
            controller: NativeLifecycleControllerV1,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
            source: (Connection, u32),
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            self.drive_profile_and_shutdown_mode(
                controller,
                local,
                attachment,
                idle_timeout,
                super::super::super::core_profiles::Source::Fixture {
                    connection: source.0,
                    uid: source.1,
                },
                RendererStartup::PeerPending,
            )
        }

        #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
        pub(in super::super::super) fn drive_profile_fixture<'a>(
            &'a mut self,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
            connection: Connection,
            uid: u32,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            use super::super::super::{attached_profiles::AttachedProfiles, core_profiles::Source};
            self.drive_attachment_mode(
                attachment,
                RendererStartup::Automatic,
                Some(AttachedProfiles::new(
                    local,
                    idle_timeout,
                    Source::Fixture { connection, uid },
                )),
            )
        }

        #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
        pub(in super::super::super) fn drive_profile_startup_fixture<'a>(
            &'a mut self,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
            source: (Connection, u32),
            request: NativeRendererStartupRequestV1,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            use super::super::super::{attached_profiles::AttachedProfiles, core_profiles::Source};
            self.drive_attachment_mode(
                attachment,
                RendererStartup::Requested(request),
                Some(AttachedProfiles::new(
                    local,
                    idle_timeout,
                    Source::Fixture {
                        connection: source.0,
                        uid: source.1,
                    },
                )),
            )
        }

        #[cfg(all(
            test,
            any(
                feature = "native-linux-gtk-profile-tests",
                feature = "native-linux-gtk-client-tests"
            ),
            feature = "native-linux-renderer-startup-evidence"
        ))]
        pub(in super::super::super) fn drive_profile_peer_startup_fixture<'a>(
            &'a mut self,
            local: &'a tokio::task::LocalSet,
            attachment: &'a mut LinuxClientAttachmentV1,
            idle_timeout: std::time::Duration,
            source: (Connection, u32),
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            use super::super::super::{attached_profiles::AttachedProfiles, core_profiles::Source};
            self.drive_attachment_mode(
                attachment,
                RendererStartup::PeerPending,
                Some(AttachedProfiles::new(
                    local,
                    idle_timeout,
                    Source::Fixture {
                        connection: source.0,
                        uid: source.1,
                    },
                )),
            )
        }

        fn drive_attachment_mode<'a>(
            &'a mut self,
            attachment: &'a mut LinuxClientAttachmentV1,
            startup: RendererStartup,
            #[cfg(feature = "native-linux-core-profile-attachment-evidence")] profiles: Option<
                super::super::super::attached_profiles::AttachedProfiles<'a>,
            >,
        ) -> impl std::future::Future<Output = Result<AttachmentExit>> + 'a {
            // Cleanup ownership exists even if the future is never polled.
            // Bound the caller's future frame. The actual core-first cleanup
            // owner is still constructed here, before any poll, inside the box.
            Box::pin(Self::run_attachment(
                AttachmentDrive {
                    pending: Pending {
                        guard: self,
                        child: attachment,
                        armed: true,
                    },
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    profiles,
                },
                startup,
            ))
        }

        // Keep each protocol step next to both source/child fences and the
        // owning cancellation context; do not split out an unguarded I/O helper.
        #[allow(clippy::too_many_lines)]
        async fn run_attachment(
            mut drive: AttachmentDrive<'_>,
            mut startup: RendererStartup,
        ) -> Result<AttachmentExit> {
            let pending = &mut drive.pending;
            #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
            if let Some(profiles) = &mut drive.profiles {
                pending
                    .child
                    .require_profile_handoff()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                profiles.check(pending.child)?;
            } else {
                pending
                    .child
                    .require_diagnostic_startup()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            }
            #[cfg(not(feature = "native-linux-core-profile-attachment-evidence"))]
            pending
                .child
                .require_diagnostic_startup()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            if startup.deferred() {
                pending
                    .child
                    .defer_renderer_startup()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            }
            #[cfg(feature = "native-linux-renderer-startup-evidence")]
            if startup.peer_pending() {
                pending
                    .child
                    .require_peer_renderer_startup()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            }
            startup.check_requester()?;
            let mut observations = pending.guard.observer.sender.subscribe();
            let mut status = pending.guard.status.clone();
            let revision = observations.borrow().revision;
            let epoch = status.borrow().epoch;
            pending
                .guard
                .initial_attachment_membership(pending.child, revision, epoch, &startup)
                .await?;
            pending.guard.current_binding(revision, epoch)?;
            let (_, pidfd) = pending.child.observe()?;
            let interval = std::time::Duration::from_millis(250);
            let mut recheck_at = tokio::time::Instant::now() + interval;
            let mut query: Option<Membership> = None;
            let mut terminal_retirement = false;
            loop {
                if attachment_binding(
                    pending,
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    drive.profiles.as_mut(),
                    revision,
                    epoch,
                )? {
                    terminal_retirement = true;
                    query = None;
                }
                startup.before_protocol()?;
                fd_pid(&pidfd)?;
                tokio::select! {
                    biased;
                    changed = observations.changed() => {
                        changed.map_err(|_| NativeLogindErrorV1::SourceLost)?;
                    }
                    changed = status.changed() => {
                        changed.map_err(|_| NativeLogindErrorV1::SourceLost)?;
                    }
                    result = async {
                        match query.as_mut() {
                            Some(query) => tokio::time::timeout_at(query.deadline, &mut query.answer)
                                .await.map_err(|_| NativeLogindErrorV1::SourceLost)?
                                .map_err(|_| NativeLogindErrorV1::SourceLost)?,
                            None => std::future::pending::<Result<MembershipReply>>().await,
                        }
                    } => {
                        if attachment_binding(
                            pending,
                            #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                            drive.profiles.as_mut(),
                            revision,
                            epoch,
                        )? {
                            terminal_retirement = true;
                            query = None;
                        } else {
                            let reply = result?;
                            let completed = query.take().ok_or(NativeLogindErrorV1::SourceLost)?;
                            pending.guard.finish_membership(pending.child, &completed, reply)?;
                            recheck_at = tokio::time::Instant::now() + interval;
                        }
                    }
                    () = tokio::time::sleep(std::time::Duration::from_millis(5)) => (),
                }
                if attachment_binding(
                    pending,
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    drive.profiles.as_mut(),
                    revision,
                    epoch,
                )? {
                    terminal_retirement = true;
                    query = None;
                }
                startup.before_protocol()?;
                fd_pid(&pidfd)?;
                let now = tokio::time::Instant::now();
                if query.as_ref().is_some_and(|query| now >= query.deadline) {
                    return refused();
                }
                if !terminal_retirement && query.is_none() && now >= recheck_at {
                    query = Some(pending.guard.begin_membership(pending.child)?);
                }
                #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                if let Some(profiles) = &mut drive.profiles {
                    profiles.check(pending.child)?;
                }
                #[cfg(all(test, feature = "native-linux-client-attachment-tests"))]
                super::super::fixture_tests::attachment_tests::record_protocol_poll();
                let progress = pending
                    .child
                    .poll_once()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                #[cfg(all(test, feature = "native-linux-client-attachment-tests"))]
                if progress
                    == wobbegong_secure_client_session::ClientAttachmentProgressV1::Encrypted
                {
                    super::super::fixture_tests::attachment_tests::record_encrypted();
                }
                if attachment_binding(
                    pending,
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    drive.profiles.as_mut(),
                    revision,
                    epoch,
                )? {
                    terminal_retirement = true;
                    query = None;
                }
                fd_pid(&pidfd)?;
                #[cfg(feature = "native-linux-renderer-startup-evidence")]
                if startup.peer_pending() {
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    if let Some(profiles) = &mut drive.profiles {
                        profiles.check(pending.child)?;
                    }
                    let reported = pending
                        .child
                        .peer_renderer_setup_received()
                        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                    if attachment_binding(
                        pending,
                        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                        drive.profiles.as_mut(),
                        revision,
                        epoch,
                    )? {
                        terminal_retirement = true;
                        query = None;
                    }
                    fd_pid(&pidfd)?;
                    if query
                        .as_ref()
                        .is_some_and(|query| tokio::time::Instant::now() >= query.deadline)
                    {
                        return refused();
                    }
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    if let Some(profiles) = &mut drive.profiles {
                        profiles.check(pending.child)?;
                    }
                    if reported {
                        if pending
                            .child
                            .accept_peer_renderer_setup()
                            .map_err(|_| NativeLogindErrorV1::SourceLost)?
                            == wobbegong_secure_client_session::ProtocolQueueResultV1::Queued
                        {
                            startup.peer_accepted()?;
                        }
                        if attachment_binding(
                            pending,
                            #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                            drive.profiles.as_mut(),
                            revision,
                            epoch,
                        )? {
                            terminal_retirement = true;
                            query = None;
                        }
                        fd_pid(&pidfd)?;
                        if query
                            .as_ref()
                            .is_some_and(|query| tokio::time::Instant::now() >= query.deadline)
                        {
                            return refused();
                        }
                        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                        if let Some(profiles) = &mut drive.profiles {
                            profiles.check(pending.child)?;
                        }
                    }
                }
                #[cfg(feature = "native-linux-renderer-startup-evidence")]
                if progress
                    == wobbegong_secure_client_session::ClientAttachmentProgressV1::Encrypted
                    && startup.peer_encrypted()
                {
                    #[cfg(all(test, feature = "native-linux-client-attachment-tests"))]
                    super::super::fixture_tests::attachment_tests::record_renderer_completed();
                }
                #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                if let Some(profiles) = &mut drive.profiles {
                    profiles.advance(pending.child).await?;
                }
                // Renderer completion itself drives one core turn. If the
                // ordinary turn just sealed input, retire outstanding membership
                // before any such additional poll could write the final receipt.
                #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                if let Some(profiles) = &drive.profiles
                    && profiles.detach_completed()
                    && pending
                        .child
                        .is_profile_retiring()
                        .map_err(|_| NativeLogindErrorV1::SourceLost)?
                {
                    return Self::finish_profile_attachment(
                        pending, profiles, query, revision, epoch,
                    )
                    .await;
                }
                if progress
                    == wobbegong_secure_client_session::ClientAttachmentProgressV1::Encrypted
                    && startup.encrypted()?
                {
                    if attachment_binding(
                        pending,
                        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                        drive.profiles.as_mut(),
                        revision,
                        epoch,
                    )? {
                        terminal_retirement = true;
                        query = None;
                    }
                    fd_pid(&pidfd)?;
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    if let Some(profiles) = &mut drive.profiles {
                        profiles.check(pending.child)?;
                    }
                    pending
                        .child
                        .complete_renderer_startup()
                        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                    if attachment_binding(
                        pending,
                        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                        drive.profiles.as_mut(),
                        revision,
                        epoch,
                    )? {
                        terminal_retirement = true;
                        query = None;
                    }
                    fd_pid(&pidfd)?;
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    if let Some(profiles) = &mut drive.profiles {
                        profiles.advance(pending.child).await?;
                    }
                    #[cfg(all(test, feature = "native-linux-client-attachment-tests"))]
                    super::super::fixture_tests::attachment_tests::record_renderer_completed();
                }
                if attachment_binding(
                    pending,
                    #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                    drive.profiles.as_mut(),
                    revision,
                    epoch,
                )? {
                    terminal_retirement = true;
                    query = None;
                }
                fd_pid(&pidfd)?;
                #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
                if let Some(profiles) = &drive.profiles
                    && profiles.detach_completed()
                    && pending
                        .child
                        .is_profile_retiring()
                        .map_err(|_| NativeLogindErrorV1::SourceLost)?
                {
                    return Self::finish_profile_attachment(
                        pending, profiles, query, revision, epoch,
                    )
                    .await;
                }
            }
        }

        // Terminal-only path. The private actual detach owner and exact child
        // core must agree before any live-process membership query is retired.
        // Never write the final receipt while a pending membership reply still
        // needs the child alive; no new requests exist after input sealing.
        #[cfg(feature = "native-linux-core-profile-attachment-evidence")]
        async fn finish_profile_attachment(
            pending: &mut Pending<'_, LinuxClientAttachmentV1>,
            profiles: &super::super::super::attached_profiles::AttachedProfiles<'_>,
            mut query: Option<Membership>,
            revision: u64,
            epoch: u64,
        ) -> Result<AttachmentExit> {
            profiles.require_detached()?;
            while let Some(current) = query.as_mut() {
                if detached_attachment_binding(pending, profiles, revision, epoch)? {
                    drop(query.take());
                    break;
                }
                if !pending
                    .child
                    .is_profile_retiring()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?
                    || tokio::time::Instant::now() >= current.deadline
                {
                    return refused();
                }
                match current.answer.try_recv() {
                    Ok(reply) => {
                        pending
                            .guard
                            .finish_membership(pending.child, current, reply?)?;
                        query = None;
                    }
                    Err(oneshot::error::TryRecvError::Empty) => {
                        #[cfg(all(test, feature = "native-linux-core-profile-attachment-tests"))]
                        super::super::super::attached_profiles::record_retirement_wait();
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    Err(oneshot::error::TryRecvError::Closed) => return refused(),
                }
            }
            loop {
                detached_attachment_binding(pending, profiles, revision, epoch)?;
                profiles.require_detached()?;
                let exited = pending
                    .child
                    .poll_profile_retirement()
                    .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                detached_attachment_binding(pending, profiles, revision, epoch)?;
                if exited {
                    profiles.require_detached()?;
                    let result = pending
                        .child
                        .finish_profile_retirement()
                        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
                    profiles.finish_recovery_handoff()?;
                    return Ok(result);
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
    }

    fn bounded_proc(path: impl AsRef<std::path::Path>) -> Result<Vec<u8>> {
        let file = File::open(path).map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let mut bytes = Vec::with_capacity(MAX_PROC_BYTES + 1);
        file.take((MAX_PROC_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        if bytes.len() > MAX_PROC_BYTES {
            return refused();
        }
        Ok(bytes)
    }

    // Both status and pidfd fdinfo expose Pid/NSpid relative to the procfs mount's
    // PID namespace. Exactly one NSpid means the task is in that namespace, not
    // a nested one. Pair this with the authenticated service's pidfd and our own
    // getpid to reject inaccessible/foreign namespace numbering, not translate it.
    pub(super) fn namespace_pid(bytes: &[u8]) -> Result<u32> {
        fn number(bytes: &[u8]) -> Result<u32> {
            let text = std::str::from_utf8(bytes).map_err(|_| NativeLogindErrorV1::SourceLost)?;
            let text = text.trim();
            if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
                return refused();
            }
            let n = text
                .parse::<u32>()
                .map_err(|_| NativeLogindErrorV1::SourceLost)?;
            if n == 0 || n > i32::MAX.cast_unsigned() {
                return refused();
            }
            Ok(n)
        }
        if bytes.len() > MAX_PROC_BYTES {
            return refused();
        }
        let mut pid = None;
        let mut namespace = None;
        for line in bytes.split(|b| *b == b'\n') {
            if let Some(bytes) = line.strip_prefix(b"Pid:") {
                if pid.replace(number(bytes)?).is_some() {
                    return refused();
                }
            } else if let Some(bytes) = line.strip_prefix(b"NSpid:")
                && namespace.replace(number(bytes)?).is_some()
            {
                return refused();
            }
        }
        match (pid, namespace) {
            (Some(pid), Some(ns)) if pid == ns => Ok(pid),
            _ => refused(),
        }
    }

    fn fd_pid(fd: impl AsFd) -> Result<u32> {
        let mut event = [rustix::event::PollFd::new(
            &fd,
            rustix::event::PollFlags::IN,
        )];
        if rustix::event::poll(
            &mut event,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )
        .map_err(|_| NativeLogindErrorV1::SourceLost)?
            != 0
        {
            return refused();
        }
        namespace_pid(&bounded_proc(format!(
            "/proc/self/fdinfo/{}",
            fd.as_fd().as_raw_fd()
        ))?)
    }
    fn current_namespace() -> Result<()> {
        if namespace_pid(&bounded_proc("/proc/self/status")?)? != std::process::id() {
            return refused();
        }
        Ok(())
    }

    async fn service_process(connection: &Connection, binding: &Binding) -> Result<(OwnedFd, u32)> {
        let message = connection
            .call_method(
                Some(BUS),
                BUS_PATH,
                Some(BUS),
                "GetConnectionCredentials",
                &(binding.owner.as_str(),),
            )
            .await
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        service_identity(&message, binding.owner_uid)
    }

    pub(super) fn service_identity(
        message: &zbus::Message,
        expected_uid: u32,
    ) -> Result<(OwnedFd, u32)> {
        // The authenticated bus, not the service or renderer, reports these.
        // Require exactly one passed process fd and reject ambiguous dictionaries.
        reply(message, BUS, 1)?;
        let PropertyMap(mut values) = message
            .body()
            .deserialize()
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let uid = u32::try_from(value(&values, "UnixUserID")?)
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let pid = u32::try_from(value(&values, "ProcessID")?)
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let fd = zbus::wire::Fd::try_from(
            values
                .remove("ProcessFD")
                .ok_or(NativeLogindErrorV1::SourceLost)?,
        )
        .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        let fd: OwnedFd = fd.try_into().map_err(|_| NativeLogindErrorV1::SourceLost)?;
        if uid != expected_uid || fd_pid(&fd)? != pid {
            return refused();
        }
        Ok((fd, pid))
    }

    async fn client_path(connection: &Connection, binding: &Binding, pid: u32) -> Result<()> {
        let message = connection
            .call_method(
                Some(binding.owner.as_str()),
                MANAGER_PATH,
                Some(MANAGER),
                "GetSessionByPID",
                &(pid,),
            )
            .await
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        reply(&message, binding.owner.as_str(), 0)?;
        let path: OwnedObjectPath = message
            .body()
            .deserialize()
            .map_err(|_| NativeLogindErrorV1::SourceLost)?;
        if path != binding.path {
            return refused();
        }
        Ok(())
    }

    pub(in super::super) async fn check(
        connection: &Connection,
        binding: &Binding,
        pid: u32,
        uid: u32,
        pidfd: &OwnedFd,
    ) -> Result<()> {
        current_namespace()?;
        if uid != binding.uid
            || fd_pid(pidfd)? != pid
            || bus_owner(connection).await? != binding.owner
        {
            return refused();
        }
        let (service, service_pid) = service_process(connection, binding).await?;
        client_path(connection, binding, pid).await?;
        let observed = snapshot(connection, binding).await?;
        if Policy::default().project(&observed) != Observed::Active {
            return refused();
        }
        client_path(connection, binding, pid).await?;
        current_namespace()?;
        if fd_pid(&service)? != service_pid
            || fd_pid(pidfd)? != pid
            || bus_owner(connection).await? != binding.owner
        {
            return refused();
        }
        Ok(())
    }
}

#[cfg(feature = "native-linux-client-session-evidence")]
pub(super) use enabled::check;

#[cfg(feature = "native-linux-core-profile-attachment-evidence")]
pub use enabled::{NativeProfileCleanupStateV1, NativeProfileSupervisorV1};

#[cfg(feature = "native-linux-core-profile-attachment-evidence")]
pub(in super::super) use enabled::AttachmentMonitor;

#[cfg(all(test, feature = "native-linux-client-session-evidence"))]
#[path = "client_tests.rs"]
mod tests;

#[cfg(all(test, feature = "native-linux-core-unlock-context-evidence"))]
mod unlock_context_hash_tests {
    use super::super::{Incarnation, OwnedObjectPath, OwnedUniqueName};
    use super::*;

    fn fixture() -> (Binding, Query) {
        let binding = Binding {
            owner: OwnedUniqueName::try_from(":1.42").unwrap(),
            owner_uid: 0,
            path: OwnedObjectPath::try_from("/org/freedesktop/login1/session/fixture").unwrap(),
            uid: 1000,
            id: "fixture".into(),
            incarnation: Some(Incarnation {
                created: 42,
                leader: 123,
                scope: "fixture.scope".into(),
                seat: (
                    "seat0".into(),
                    OwnedObjectPath::try_from("/org/freedesktop/login1/seat/seat0").unwrap(),
                ),
                vt: 1,
                kind: "wayland".into(),
                account: super::super::account::AccountName::parse("fixture").unwrap(),
            }),
        };
        let (answer, _receiver) = oneshot::channel();
        let query = Query {
            revision: 4,
            epoch: 5,
            deadline: tokio::time::Instant::now(),
            answer,
            pid: 456,
            uid: 1000,
            // Hash-encoding test only. No membership query is executed and this
            // non-process FD could never pass the actual source adapter.
            pidfd: std::fs::File::open("/dev/null").unwrap().into(),
        };
        (binding, query)
    }

    #[test]
    fn every_session_process_source_and_revocation_component_changes_context() {
        let (binding, query) = fixture();
        let original = query.context(&binding).unwrap();
        assert_ne!(original, [0; 32]);
        for field in 0..16 {
            let (mut binding, mut query) = fixture();
            let incarnation = binding.incarnation.as_mut().unwrap();
            match field {
                0 => binding.owner = OwnedUniqueName::try_from(":1.43").unwrap(),
                1 => binding.owner_uid += 1,
                2 => {
                    binding.path =
                        OwnedObjectPath::try_from("/org/freedesktop/login1/session/other").unwrap();
                }
                3 => binding.uid += 1,
                4 => binding.id.push('2'),
                5 => incarnation.created += 1,
                6 => incarnation.leader += 1,
                7 => incarnation.scope.push('2'),
                8 => incarnation.seat.0.push('2'),
                9 => {
                    incarnation.seat.1 =
                        OwnedObjectPath::try_from("/org/freedesktop/login1/seat/seat1").unwrap();
                }
                10 => incarnation.vt += 1,
                11 => incarnation.kind = "x11".into(),
                12 => query.pid += 1,
                13 => query.uid += 1,
                14 => query.revision += 1,
                15 => {
                    incarnation.account =
                        super::super::account::AccountName::parse("other").unwrap();
                }
                _ => unreachable!(),
            }
            assert_ne!(original, query.context(&binding).unwrap(), "field {field}");
        }
        let (mut binding, mut query) = fixture();
        query.epoch += 1;
        assert_ne!(original, query.context(&binding).unwrap());
        binding.incarnation = None;
        assert!(query.context(&binding).is_err());
    }

    #[test]
    fn context_strings_are_length_delimited_not_ambiguous_concatenation() {
        let (mut first, query) = fixture();
        let (mut second, _) = fixture();
        first.id = "ab".into();
        first.incarnation.as_mut().unwrap().scope = "c.scope".into();
        second.id = "a".into();
        second.incarnation.as_mut().unwrap().scope = "bc.scope".into();
        assert_ne!(
            query.context(&first).unwrap(),
            query.context(&second).unwrap()
        );
    }

    #[test]
    fn session_account_description_requires_pinned_incarnation_and_unprivileged_uid() {
        use super::super::account::SessionAccount;
        let (mut binding, _) = fixture();
        assert!(
            SessionAccount::from_binding(&binding)
                .unwrap()
                .matches_uid(1000)
        );
        for uid in [0, u32::MAX] {
            binding.uid = uid;
            assert!(SessionAccount::from_binding(&binding).is_err());
        }
        binding.uid = 1000;
        binding.incarnation = None;
        assert!(SessionAccount::from_binding(&binding).is_err());
    }
}
