//! Opt-in fixed synthetic call controls for the Linux comparison trace.
//!
//! Not logical API 1.0, a wire extension, a real call or device permission.
//! No media, device identifier, frame buffer, peer, key or callback is accepted.
//! Each existing session retains at most one call; lock/close removes it.
use super::{ApiError, ClientCoreApi, SessionHandle};
use std::fmt;

/// Closed fixture audio-device choices; neither opens a native device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticAudioDeviceV1 {
    /// Fixed built-in device label.
    BuiltIn,
    /// Fixed headset label.
    Headset,
}

/// Synchronous, closed synthetic control commands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticCallControlV1 {
    /// Sets the local synthetic microphone mute state.
    Mute(bool),
    /// Sets the local synthetic playback mute state.
    Deafen(bool),
    /// Enables/disables only the fixed synthetic preview indicator.
    Preview(bool),
    /// Selects a fixed synthetic device label.
    AudioDevice(SyntheticAudioDeviceV1),
}

/// Bounded owned presentation; no live media or authorization is represented.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyntheticCallViewV1 {
    /// Synthetic microphone is muted.
    pub muted: bool,
    /// Synthetic playback is muted.
    pub deafened: bool,
    /// Shell may display its fixed test pattern; no camera was opened.
    pub preview: bool,
    /// Fixed synthetic device selection.
    pub audio_device: SyntheticAudioDeviceV1,
}

/// Session-bound opaque call reference. Old references never target a new call.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SyntheticCallHandleV1 {
    session: SessionHandle,
    sequence: u32,
}
impl fmt::Debug for SyntheticCallHandleV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SyntheticCallHandleV1([redacted])")
    }
}

/// Fixed errors; no device identifiers, media or caller strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyntheticCallErrorV1 {
    /// The existing core/session/lock validation refused access.
    Core(ApiError),
    /// This session already owns its one call.
    Busy,
    /// This call ended or was retired by lock/close/replacement.
    StaleCall,
    /// The call sequence cannot advance without wrapping.
    Exhausted,
}
impl From<ApiError> for SyntheticCallErrorV1 {
    fn from(value: ApiError) -> Self {
        Self::Core(value)
    }
}

pub(super) struct CallState {
    sequence: u32,
    view: SyntheticCallViewV1,
}

impl ClientCoreApi {
    /// Starts one fixed synthetic call in an unlocked session, initially muted.
    ///
    /// # Errors
    /// Refuses invalid/locked sessions, an existing call, or exhausted IDs.
    pub fn begin_synthetic_call(
        &mut self,
        session: SessionHandle,
    ) -> Result<SyntheticCallHandleV1, SyntheticCallErrorV1> {
        self.unlocked_profile(session)?;
        let index = self.session_index(session)?;
        let state = self.sessions[index]
            .state
            .as_mut()
            .ok_or(SyntheticCallErrorV1::StaleCall)?;
        if state.call.is_some() {
            return Err(SyntheticCallErrorV1::Busy);
        }
        let sequence = state.next_call;
        let next = sequence
            .checked_add(1)
            .ok_or(SyntheticCallErrorV1::Exhausted)?;
        state.call = Some(CallState {
            sequence,
            view: SyntheticCallViewV1 {
                muted: true,
                deafened: false,
                preview: false,
                audio_device: SyntheticAudioDeviceV1::BuiltIn,
            },
        });
        state.next_call = next;
        Ok(SyntheticCallHandleV1 { session, sequence })
    }

    fn checked_call(&self, call: SyntheticCallHandleV1) -> Result<usize, SyntheticCallErrorV1> {
        self.unlocked_profile(call.session)?;
        let index = self.session_index(call.session)?;
        let state = self.sessions[index]
            .state
            .as_ref()
            .ok_or(SyntheticCallErrorV1::StaleCall)?;
        if state
            .call
            .as_ref()
            .is_none_or(|state| state.sequence != call.sequence)
        {
            return Err(SyntheticCallErrorV1::StaleCall);
        }
        Ok(index)
    }

    /// Reads the current synthetic control state after fresh core validation.
    ///
    /// # Errors
    /// Refuses stale/foreign calls or an unavailable/locked owning session.
    pub fn synthetic_call_view(
        &self,
        call: SyntheticCallHandleV1,
    ) -> Result<SyntheticCallViewV1, SyntheticCallErrorV1> {
        let index = self.checked_call(call)?;
        Ok(self.sessions[index]
            .state
            .as_ref()
            .ok_or(SyntheticCallErrorV1::StaleCall)?
            .call
            .as_ref()
            .ok_or(SyntheticCallErrorV1::StaleCall)?
            .view)
    }

    /// Updates one fixed control; no native action or asynchronous work occurs.
    ///
    /// # Errors
    /// Refuses stale/foreign calls or an unavailable/locked owning session.
    pub fn control_synthetic_call(
        &mut self,
        call: SyntheticCallHandleV1,
        control: SyntheticCallControlV1,
    ) -> Result<SyntheticCallViewV1, SyntheticCallErrorV1> {
        let index = self.checked_call(call)?;
        let view = &mut self.sessions[index]
            .state
            .as_mut()
            .ok_or(SyntheticCallErrorV1::StaleCall)?
            .call
            .as_mut()
            .ok_or(SyntheticCallErrorV1::StaleCall)?
            .view;
        match control {
            SyntheticCallControlV1::Mute(value) => view.muted = value,
            SyntheticCallControlV1::Deafen(value) => view.deafened = value,
            SyntheticCallControlV1::Preview(value) => view.preview = value,
            SyntheticCallControlV1::AudioDevice(value) => view.audio_device = value,
        }
        Ok(*view)
    }

    /// Ends exactly this call, releasing the session's call slot.
    ///
    /// # Errors
    /// Refuses stale/foreign calls or an unavailable/locked owning session.
    pub fn end_synthetic_call(
        &mut self,
        call: SyntheticCallHandleV1,
    ) -> Result<(), SyntheticCallErrorV1> {
        let index = self.checked_call(call)?;
        self.sessions[index]
            .state
            .as_mut()
            .ok_or(SyntheticCallErrorV1::StaleCall)?
            .call = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CLIENT_CORE_API_VERSION, SyntheticUnlockApproval};

    #[test]
    fn exhausted_call_sequence_refuses_without_occupying_the_slot() {
        let mut core = ClientCoreApi::new().unwrap();
        let negotiated = core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
        let profile = core.create_synthetic_profile(negotiated).unwrap().handle;
        core.simulate_second_device_approval(profile).unwrap();
        core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
            .unwrap();
        let session = core.open_session(negotiated, profile).unwrap();
        let index = core.session_index(session).unwrap();
        core.sessions[index].state.as_mut().unwrap().next_call = u32::MAX;
        assert_eq!(
            core.begin_synthetic_call(session),
            Err(SyntheticCallErrorV1::Exhausted)
        );
        assert!(core.sessions[index].state.as_ref().unwrap().call.is_none());
        assert_eq!(
            core.sessions[index].state.as_ref().unwrap().next_call,
            u32::MAX
        );
    }
}
