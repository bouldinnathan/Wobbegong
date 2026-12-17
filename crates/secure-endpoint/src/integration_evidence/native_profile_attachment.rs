//! Fixed-source, borrowed encrypted-child driver. No command or provider injection.

use super::{Binding, NativeProfileLifecycleErrorV1, NativeProfileLifecycleV1, Result};
use crate::integration_evidence::{NativeLogindErrorV1, NativeRendererStartupRequestV1};
use std::{
    convert::Infallible,
    fmt::{self, Debug, Formatter},
    future::Future,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};
use wobbegong_secure_client_session::LinuxClientAttachmentV1;

type Driver<'a> =
    Pin<Box<dyn Future<Output = std::result::Result<Infallible, NativeLogindErrorV1>> + 'a>>;

/// Exclusive borrow of one selected profile's own source and one owned child.
///
/// Cannot succeed, unlock, inject commands, provide native/display authority or
/// acknowledge child cleanup. Error/Drop destroys the inner fixed-source driver
/// before releasing its retained profile binding. This synchronously closes the
/// child's local protocol/storage and requests child stop, including unpolled Drop.
/// The caller still owns exact-child reaping; the profile owns both native tasks.
///
/// Currently drives the existing diagnostic-only encrypted core. It is not a
/// `SelectProfile`/`Detach` command implementation or a private-view output fence.
/// No arbitrary Future, callback, caller profile path or source guard is accepted.
pub struct NativeProfileAttachmentDriverV1<'a> {
    inner: Option<Driver<'a>>,
    binding: Option<Rc<Binding>>,
}
impl Debug for NativeProfileAttachmentDriverV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileAttachmentDriverV1([redacted])")
    }
}
impl Future for NativeProfileAttachmentDriverV1<'_> {
    type Output = Result<Infallible>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this
            .binding
            .as_ref()
            .is_none_or(|binding| binding.check().is_err())
        {
            this.inner = None;
            this.binding = None;
            return Poll::Ready(Err(NativeProfileLifecycleErrorV1::Unavailable));
        }
        let Some(inner) = &mut this.inner else {
            return Poll::Ready(Err(NativeProfileLifecycleErrorV1::Unavailable));
        };
        let progress = inner.as_mut().poll(cx);
        if progress.is_ready()
            || this
                .binding
                .as_ref()
                .is_none_or(|binding| binding.check().is_err())
        {
            // Do not defer inner cancellation to this wrapper's eventual Drop:
            // callers may retain an already-completed Future after polling it.
            this.inner = None;
            this.binding = None;
            return Poll::Ready(Err(NativeProfileLifecycleErrorV1::Unavailable));
        }
        Poll::Pending
    }
}

enum Startup {
    Automatic,
    Requested(NativeRendererStartupRequestV1),
}
impl NativeProfileLifecycleV1 {
    /// Drive an owned encrypted child using THIS profile's retained login1 guard.
    ///
    /// Performs actual exact-child membership checks and original startup/lifecycle
    /// deadlines through the existing guard. Rechecks this profile's registry
    /// binding before/after each driven poll. The returned future borrows both
    /// owners: profile detach and child replacement cannot occur while it lives.
    ///
    /// This remains diagnostic-only and evidence-only. Installed peer/display
    /// provenance, fresh-human authorization and native GUI commands stay absent.
    pub fn drive_owned_attachment<'a>(
        &'a mut self,
        child: &'a mut LinuxClientAttachmentV1,
    ) -> NativeProfileAttachmentDriverV1<'a> {
        self.profile_driver(child, Startup::Automatic)
    }

    /// Same fixed-source driver with the existing typed renderer-startup request.
    /// It preserves the original clock and unpolled cancellation behavior; the
    /// request supplies timing input, not display/human/native authorization.
    pub fn drive_owned_attachment_with_renderer_startup<'a>(
        &'a mut self,
        child: &'a mut LinuxClientAttachmentV1,
        request: NativeRendererStartupRequestV1,
    ) -> NativeProfileAttachmentDriverV1<'a> {
        self.profile_driver(child, Startup::Requested(request))
    }

    fn profile_driver<'a>(
        &'a mut self,
        child: &'a mut LinuxClientAttachmentV1,
        startup: Startup,
    ) -> NativeProfileAttachmentDriverV1<'a> {
        let binding = self
            .check()
            .ok()
            .and_then(|_| self.binding.as_ref().map(Rc::clone));
        match (binding, self.source.as_mut()) {
            (Some(binding), Some(source)) => {
                let inner: Driver<'a> = match startup {
                    Startup::Automatic => Box::pin(source.drive_owned_attachment(child)),
                    Startup::Requested(request) => Box::pin(
                        source.drive_owned_attachment_with_renderer_startup(child, request),
                    ),
                };
                NativeProfileAttachmentDriverV1 {
                    inner: Some(inner),
                    binding: Some(binding),
                }
            }
            (_, source) => {
                if let Some(source) = source {
                    source.revoke_and_stop();
                }
                if let Some(task) = self
                    .controller
                    .as_ref()
                    .and_then(|owner| owner.task.as_ref())
                {
                    task.abort();
                }
                child.request_stop();
                NativeProfileAttachmentDriverV1 {
                    inner: None,
                    binding: None,
                }
            }
        }
    }
}
