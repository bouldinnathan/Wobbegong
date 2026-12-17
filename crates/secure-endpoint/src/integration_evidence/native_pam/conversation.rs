//! One bounded secret response; PAM text is never displayed, retained or logged.

use super::{REFUSED, Result, unavailable};
use pam_client2::{ConversationHandler, ErrorCode};
use std::ffi::{CStr, CString};
use zeroize::Zeroizing;

pub(super) struct Conversation<'a, G> {
    guard: &'a mut G,
    password: Option<Zeroizing<Vec<u8>>>,
    armed: bool,
    answered: bool,
    failed: bool,
}
impl<'a, G: FnMut() -> Result<()>> Conversation<'a, G> {
    pub(super) fn new(guard: &'a mut G) -> Self {
        Self {
            guard,
            password: None,
            armed: false,
            answered: false,
            failed: false,
        }
    }
    fn current(&mut self) -> Result<()> {
        if self.failed || (self.guard)().is_err() {
            self.refuse();
            return Err(REFUSED);
        }
        Ok(())
    }
    fn refuse(&mut self) {
        self.failed = true;
        self.password = None;
    }
    pub(super) fn arm(&mut self, password: Zeroizing<Vec<u8>>) -> Result<()> {
        self.current()?;
        if self.armed
            || self.answered
            || password.is_empty()
            || password.len() > super::PASSWORD_LIMIT
            || password.contains(&0)
        {
            self.refuse();
            return Err(REFUSED);
        }
        self.armed = true;
        self.password = Some(password);
        Ok(())
    }
    pub(super) fn accepted(&mut self) -> Result<()> {
        self.current()?;
        if !self.armed || !self.answered || self.password.is_some() {
            self.refuse();
            return Err(REFUSED);
        }
        Ok(())
    }
    fn answer(&mut self) -> Result<CString> {
        self.current()?;
        if !self.armed || self.answered {
            self.refuse();
            return Err(REFUSED);
        }
        let password = self.password.take().ok_or(REFUSED)?;
        // CString and the binding's strdup copy are NOT zeroizing. Their
        // lifetimes are confined to the dedicated worker, which must exit.
        let result = CString::new(password.as_slice()).map_err(unavailable)?;
        self.answered = true;
        Ok(result)
    }
}
impl<G: FnMut() -> Result<()>> ConversationHandler for Conversation<'_, G> {
    fn prompt_echo_off(&mut self, _prompt: &CStr) -> std::result::Result<CString, ErrorCode> {
        self.answer().map_err(|_| ErrorCode::CONV_ERR)
    }
    fn prompt_echo_on(&mut self, _prompt: &CStr) -> std::result::Result<CString, ErrorCode> {
        self.refuse();
        Err(ErrorCode::CONV_ERR)
    }
    fn text_info(&mut self, _message: &CStr) {
        self.refuse();
    }
    fn error_msg(&mut self, _message: &CStr) {
        self.refuse();
    }
    fn radio_prompt(&mut self, _prompt: &CStr) -> std::result::Result<bool, ErrorCode> {
        self.refuse();
        Err(ErrorCode::CONV_ERR)
    }
    fn binary_prompt(
        &mut self,
        _kind: u8,
        _data: &[u8],
    ) -> std::result::Result<(u8, Vec<u8>), ErrorCode> {
        self.refuse();
        Err(ErrorCode::CONV_ERR)
    }
}
