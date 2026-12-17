//! One concrete contact job, retained beyond cancellation of borrowed driving.
use super::logind::NativeLogindErrorV1;
use crate::integration_evidence::{
    NativeContactPromptProgressV1, NativeProfileContactCeremonyV1, NativeProfileContactPromptV1,
    NativeProfileLifecycleV1,
};
use std::{cell::RefCell, rc::Rc, task::Context, task::Poll, time::Instant};
use wobbegong_secure_client_session::{
    CoreUnlockIntentV1, LinuxClientAttachmentV1, LinuxClientExecutableV1, TrustedDesktopWaylandV1,
};

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;

#[path = "native_contact_selection_dispatch.rs"]
mod selection;
use selection::Selection;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Phase {
    Prompting,
    Draining,
    Committing,
    Delivering,
}
#[cfg(test)]
impl Phase {
    const fn index(self) -> usize {
        match self {
            Self::Prompting => 0,
            Self::Draining => 1,
            Self::Committing => 2,
            Self::Delivering => 3,
        }
    }
}
// Fixed test-only observations survive the content driver's transient phase.
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
thread_local! {
    static MESSAGE_STATE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("idle") };
    static MESSAGE_PROGRESS: std::cell::Cell<&'static str> = const { std::cell::Cell::new("idle") };
    static CONTACT_PHASE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("idle") };
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn fixture_message_state(state: &'static str, progress: bool) {
    MESSAGE_STATE.with(|value| value.set(state));
    if progress {
        MESSAGE_PROGRESS.with(|value| value.set(state));
    }
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn report_fixture_message_state() {
    eprintln!(
        "native-message-observation={},{},{}",
        MESSAGE_STATE.with(std::cell::Cell::get),
        MESSAGE_PROGRESS.with(std::cell::Cell::get),
        CONTACT_PHASE.with(std::cell::Cell::get),
    );
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
fn fixture_contact_phase(phase: Option<Phase>) {
    if phase == Some(Phase::Prompting) {
        MESSAGE_STATE.with(|value| value.set("idle"));
        MESSAGE_PROGRESS.with(|value| value.set("idle"));
    }
    CONTACT_PHASE.with(|value| {
        value.set(match phase {
            None => "idle",
            Some(Phase::Prompting) => "prompting",
            Some(Phase::Draining) => "draining",
            Some(Phase::Committing) => "committing",
            Some(Phase::Delivering) => "delivering",
        });
    });
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
#[test]
fn fixture_message_progress_survives_idle_and_resets_for_next_contact() {
    fixture_contact_phase(Some(Phase::Prompting));
    fixture_message_state("recorded", true);
    fixture_message_state("poll-idle", false);
    assert_eq!(MESSAGE_STATE.with(std::cell::Cell::get), "poll-idle");
    assert_eq!(MESSAGE_PROGRESS.with(std::cell::Cell::get), "recorded");
    fixture_contact_phase(Some(Phase::Delivering));
    assert_eq!(CONTACT_PHASE.with(std::cell::Cell::get), "delivering");
    fixture_contact_phase(Some(Phase::Prompting));
    assert_eq!(MESSAGE_STATE.with(std::cell::Cell::get), "idle");
    assert_eq!(MESSAGE_PROGRESS.with(std::cell::Cell::get), "idle");
    fixture_contact_phase(None);
}
struct Job {
    selection: Selection,
    owner: Box<NativeProfileContactPromptV1>,
    phase: Phase,
    #[cfg(test)]
    phase_started: Instant,
    #[cfg(test)]
    phase_times_ms: [u32; 4],
}
impl Job {
    fn transition(&mut self, phase: Phase) {
        #[cfg(test)]
        {
            self.phase_times_ms[self.phase.index()] =
                self.phase_started.elapsed().as_millis().min(60_000) as u32;
            self.phase_started = Instant::now();
        }
        self.phase = phase;
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        fixture_contact_phase(Some(phase));
    }

    #[cfg(test)]
    fn timing_ms(&self) -> [u32; 4] {
        let mut timings = self.phase_times_ms;
        timings[self.phase.index()] = self.phase_started.elapsed().as_millis().min(60_000) as u32;
        timings
    }
}
struct Configuration {
    prompt: LinuxClientExecutableV1,
    desktop: TrustedDesktopWaylandV1,
}
#[derive(Default)]
struct State {
    job: Option<Job>,
    configuration: Option<Configuration>,
    stopped_at: Option<Instant>,
    failed: bool,
    late: bool,
}
impl State {
    #[cfg(test)]
    fn report_refusal(&self) {
        eprintln!(
            "{}",
            match self.job.as_ref().map(|job| job.phase) {
                Some(Phase::Prompting) => "native-contact-prompting-refused",
                Some(Phase::Draining) => "native-contact-draining-refused",
                Some(Phase::Committing) => "native-contact-committing-refused",
                Some(Phase::Delivering) => "native-contact-delivering-refused",
                None => "native-contact-idle-refused",
            }
        );
        if let Some(job) = &self.job {
            eprintln!("contact-owner timing ms {:?}", job.timing_ms());
        }
    }
    fn check(&self) -> Result<()> {
        if self.stopped_at.is_some() || self.failed || self.late {
            return Err(LOST);
        }
        Ok(())
    }
    fn stop(&mut self) {
        self.stopped_at.get_or_insert_with(Instant::now);
        self.configuration = None;
        if let Some(job) = &mut self.job {
            job.selection.clear();
            job.owner.cancel();
        }
    }
}
impl Drop for State {
    fn drop(&mut self) {
        self.stop();
    }
}

// This slot is shared only by the concrete supervisor and its content driver.
// No borrowed future owns the sole reference to a still-unobserved prompt.
#[derive(Clone, Default)]
pub(super) struct ContactOwner(Rc<RefCell<State>>);
impl ContactOwner {
    pub(super) fn configure(
        &self,
        prompt: LinuxClientExecutableV1,
        desktop: TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let mut state = self.0.borrow_mut();
        state.check()?;
        if state.configuration.is_some() || state.job.is_some() {
            state.failed = true;
            state.stop();
            return Err(LOST);
        }
        state.configuration = Some(Configuration { prompt, desktop });
        Ok(())
    }
    pub(super) fn configured(&self) -> Result<bool> {
        let state = self.0.borrow();
        state.check()?;
        Ok(state.configuration.is_some())
    }
    pub(super) fn phase(&self) -> Result<Option<Phase>> {
        let state = self.0.borrow();
        state.check()?;
        Ok(state.job.as_ref().map(|job| job.phase))
    }
    pub(super) fn has_job(&self) -> bool {
        self.0.borrow().job.is_some()
    }
    pub(super) fn begin(
        &self,
        ceremony: NativeProfileContactCeremonyV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            if state.job.is_some() {
                return Err(LOST);
            }
            let configuration = state.configuration.as_ref().ok_or(LOST)?;
            if configuration.desktop.socket_path() != desktop.socket_path() {
                return Err(LOST);
            }
            let executable = configuration.prompt.try_duplicate().map_err(|_| LOST)?;
            let owner = ceremony
                .prepare_prompt(child, native, intent, desktop)
                .map_err(|_| LOST)?;
            // Retain before spawn: even a failed post-spawn fence owes cleanup.
            #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
            fixture_contact_phase(Some(Phase::Prompting));
            state.job = Some(Job {
                selection: Selection::default(),
                owner: Box::new(owner),
                phase: Phase::Prompting,
                #[cfg(test)]
                phase_started: Instant::now(),
                #[cfg(test)]
                phase_times_ms: [60_001; 4],
            });
            state
                .job
                .as_mut()
                .ok_or(LOST)?
                .owner
                .start(child, native, intent, desktop, executable)
                .map_err(|_| LOST)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    // One bounded step only. True follows consuming disposal, never a supplied
    // result, cached success bit or merely retired comparison preview.
    pub(super) fn poll(
        &self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            let Some(job) = &mut state.job else {
                #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
                fixture_contact_phase(None);
                return Ok(false);
            };
            match job.phase {
                Phase::Prompting => {
                    if job
                        .owner
                        .poll_once(child, native, intent, desktop)
                        .map_err(|_| LOST)?
                        == NativeContactPromptProgressV1::Reaped
                    {
                        job.owner
                            .begin_output_retirement(child, native, intent, desktop)
                            .map_err(|_| LOST)?;
                        job.transition(Phase::Draining);
                    }
                }
                Phase::Draining => {
                    if job
                        .owner
                        .poll_output_retirement(child, native, intent, desktop)
                        .map_err(|_| LOST)?
                    {
                        job.owner
                            .begin_commit(child, native, intent, desktop)
                            .map_err(|_| LOST)?;
                        job.transition(Phase::Committing);
                    }
                }
                Phase::Committing => {
                    if let Poll::Ready(result) = job
                        .owner
                        .poll_commit_checked(cx, child, native, intent, desktop)
                    {
                        result.map_err(|_| {
                            #[cfg(test)]
                            eprintln!("native-contact-commit-poll-refused");
                            LOST
                        })?;
                        job.owner
                            .record_completion(child, native, intent, desktop)
                            .map_err(|_| {
                                #[cfg(test)]
                                eprintln!("native-contact-commit-record-refused");
                                LOST
                            })?;
                        job.selection =
                            Selection::install(&mut job.owner, child, native, intent, desktop)
                                .inspect_err(|_| {
                                    #[cfg(test)]
                                    eprintln!("native-contact-commit-selection-refused");
                                })?;
                        job.transition(Phase::Delivering);
                    }
                }
                Phase::Delivering => {
                    job.selection.collect()?;
                    if !job.owner.is_outcome_current().map_err(|_| LOST)? {
                        if !job.selection.is_empty() {
                            return Err(LOST);
                        }
                        #[cfg(all(
                            test,
                            feature = "native-linux-core-credential-composition-tests"
                        ))]
                        fixture_contact_phase(None);
                        let Job {
                            selection, owner, ..
                        } = state.job.take().ok_or(LOST)?;
                        drop(selection);
                        owner
                            .retire_completed(child, native, intent, desktop)
                            .map_err(|_| LOST)?;
                        return Ok(true);
                    }
                    job.selection
                        .advance(&mut job.owner, cx, child, native, intent, desktop)?;
                    if let Poll::Ready(result) = job
                        .owner
                        .poll_commit_checked(cx, child, native, intent, desktop)
                    {
                        result.map_err(|_| LOST)?;
                    }
                }
            }
            Ok(false)
        })();
        if result.is_err() {
            #[cfg(test)]
            state.report_refusal();
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(super) fn begin_cleanup(&self) {
        self.0.borrow_mut().stop();
    }
    pub(super) fn poll_cleanup(&self) -> bool {
        let mut state = self.0.borrow_mut();
        state.stop();
        let Some(job) = &mut state.job else {
            return true;
        };
        if let Ok((reaped, late)) = job.owner.poll_cleanup() {
            state.late |= late;
            if reaped {
                state.job = None;
            }
            reaped
        } else {
            state.failed = true;
            false
        }
    }
    pub(super) fn failed(&self) -> bool {
        self.0.borrow().failed
    }
    pub(super) fn late(&self) -> bool {
        self.0.borrow().late
    }

    #[cfg(test)]
    pub(in crate::integration_evidence) fn retain_component(
        &self,
        owner: NativeProfileContactPromptV1,
    ) -> Result<()> {
        let mut state = self.0.borrow_mut();
        state.check()?;
        if state.job.is_some() {
            return Err(LOST);
        }
        state.job = Some(Job {
            selection: Selection::default(),
            owner: Box::new(owner),
            phase: Phase::Prompting,
            #[cfg(test)]
            phase_started: Instant::now(),
            #[cfg(test)]
            phase_times_ms: [60_001; 4],
        });
        Ok(())
    }
}

#[cfg(test)]
#[path = "native_contact_supervision_tests.rs"]
mod tests;
