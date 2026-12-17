//! Joins the original context lifetime to actual portal transport cleanup.
//! The GUI must retain one `Owner` across attempts and recheck the core/window
//! context on its event loop while an active selection is displayed.
use crate::{
    portal_owner::{Error, Event, Owner, Token},
    portal_protocol::{PortalSession, checked},
    portal_transport::{Failure, PrivateBus},
};
use std::{cell::RefCell, rc::Rc, time::Instant};

pub struct Attempt<C: Copy + Eq> {
    owner: Rc<RefCell<Owner<C>>>,
    token: Token,
    selection: Option<PortalSession>,
}

fn failure(error: Error) -> Failure {
    match error {
        Error::Busy => Failure::Busy,
        Error::Expired => Failure::Expired,
        Error::Closing => Failure::Cancelled,
        _ => Failure::Revoked,
    }
}

impl<C: Copy + Eq + 'static> Attempt<C> {
    /// Selects one source through a private desktop portal connection.
    ///
    /// # Errors
    /// Refuses unavailable transport, lost context, expired selection, invalid
    /// portal replies, or a source whose granted `PipeWire` connection is invalid.
    pub async fn select(
        owner: Rc<RefCell<Owner<C>>>,
        context: C,
        address: &str,
        parent: &str,
        current: impl Fn() -> Option<C>,
    ) -> Result<Self, Failure> {
        if current() != Some(context) {
            return Err(Failure::Revoked);
        }
        let token = owner
            .borrow_mut()
            .begin(context, Instant::now())
            .map_err(failure)?;
        let mut attempt = Self {
            owner: owner.clone(),
            token,
            selection: None,
        };
        let cleanup_owner = owner.clone();
        let opening = PrivateBus::connect_tracked(address, move |result| {
            let mut owner = cleanup_owner.borrow_mut();
            // The exact token prevents late cleanup from freeing another attempt.
            let _ = owner.cancel(token);
            if result.is_ok() {
                let _ = owner.transport_closed(token);
            }
        });
        let mut guard = || {
            let observed = current();
            owner
                .borrow_mut()
                .check(token, observed, Instant::now())
                .map_err(failure)
        };
        let bus = checked(opening, &mut guard).await??;
        let observed = current();
        owner
            .borrow_mut()
            .event(token, observed, Instant::now(), Event::Connected)
            .map_err(failure)?;
        let mut stage = |event| {
            let observed = current();
            owner
                .borrow_mut()
                .event(token, observed, Instant::now(), event)
                .map(|_| ())
                .map_err(failure)
        };
        attempt.selection = Some(PortalSession::select(bus, parent, &mut guard, &mut stage).await?);
        attempt.check(current())?;
        Ok(attempt)
    }

    /// Publishes at most one bounded frame under opening and closing guards.
    ///
    /// # Errors
    /// Refuses revoked context, lost native sources, or invalid frame metadata;
    /// a refusal cancels the attempt and retains pending transport cleanup.
    pub fn poll_frame(
        &mut self,
        mut current: impl FnMut() -> Option<C>,
        publish: impl FnMut(crate::portal_frame::Frame<'_>),
    ) -> Result<bool, Failure> {
        let result = {
            let owner = &self.owner;
            let token = self.token;
            let mut guard = || {
                owner
                    .borrow_mut()
                    .check(token, current(), Instant::now())
                    .map_err(failure)
            };
            self.selection
                .as_ref()
                .ok_or(Failure::Revoked)
                .and_then(|selection| selection.poll_frame(&mut guard, publish))
        };
        if result.is_err() {
            self.cancel();
        }
        result
    }

    /// Rechecks the original context and native selection.
    ///
    /// # Errors
    /// Refuses stale, expired, closing or revoked work and initiates cleanup.
    pub fn check(&mut self, current: Option<C>) -> Result<(), Failure> {
        let lifetime = self
            .owner
            .borrow_mut()
            .check(self.token, current, Instant::now())
            .map_err(failure);
        let result =
            lifetime.and_then(|()| self.selection.as_ref().ok_or(Failure::Revoked)?.check());
        if result.is_err() {
            self.cancel();
        }
        result
    }
}

impl<C: Copy + Eq> Attempt<C> {
    pub fn cancel(&mut self) {
        let _ = self.owner.borrow_mut().cancel(self.token);
        // Drop outside the RefCell borrow: already-closed transport may invoke
        // its cleanup witness synchronously.
        if let Some(selection) = self.selection.take() {
            selection.close(|_| {});
        }
    }
}

impl<C: Copy + Eq> Drop for Attempt<C> {
    fn drop(&mut self) {
        self.cancel();
    }
}
