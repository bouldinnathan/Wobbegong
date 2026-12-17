//! Exact charged preview bookkeeping. Native provenance stays in the fixed adapter.
use super::{CoreMessageDraftResourcesV1, Pending, Shared};
use crate::{
    BufferClassV1, CoreSessionErrorV1, RetainedBytesV1,
    core_session::{After, LinuxCoreSessionV1, Outgoing, Phase, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandKindV1, MAX_DRAFT_BYTES_V1, ReferenceKindV1, UntrustedReferenceV1},
    encoded_response_len_v1,
    response::{UntrustedResponseEnvelopeV1, UntrustedResponseV1, UntrustedViewV1},
};
use std::{mem, rc::Rc, string::String};
use zeroize::Zeroizing;

struct Preview {
    draft: Zeroizing<[u8; 16]>,
    conversation: Zeroizing<[u8; 16]>,
    body: Zeroizing<String>,
    _memory: MetadataCharge,
}
impl Preview {
    fn with_view<R>(&self, use_view: impl FnOnce(UntrustedViewV1<'_>) -> Result<R>) -> Result<R> {
        use_view(UntrustedViewV1::DraftPreview {
            draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &self.draft)
                .map_err(|_| CoreSessionErrorV1)?,
            conversation: UntrustedReferenceV1::new(
                ReferenceKindV1::Conversation,
                &self.conversation,
            )
            .map_err(|_| CoreSessionErrorV1)?,
            body: &self.body,
        })
    }
}
fn capture(
    original: &RetainedBytesV1,
    draft: &[u8; 16],
    conversation: &[u8; 16],
    expected: &str,
    view: &UntrustedViewV1<'_>,
) -> Result<Preview> {
    let UntrustedViewV1::DraftPreview {
        draft: name,
        conversation: parent,
        body,
    } = view
    else {
        return Err(CoreSessionErrorV1);
    };
    if name.kind() != ReferenceKindV1::Draft
        || name.opaque() != draft
        || parent.kind() != ReferenceKindV1::Conversation
        || parent.opaque() != conversation
        || draft == conversation
        || body != &expected
        || expected.is_empty()
        || expected.len() > MAX_DRAFT_BYTES_V1
    {
        return Err(CoreSessionErrorV1);
    }
    let memory = original
        .charge_core_work_metadata(MAX_DRAFT_BYTES_V1 + mem::size_of::<Completion>() + 512)
        .map_err(|_| CoreSessionErrorV1)?;
    let mut text = Zeroizing::new(String::new());
    text.try_reserve_exact(body.len())
        .map_err(|_| CoreSessionErrorV1)?;
    if text.capacity() > MAX_DRAFT_BYTES_V1 {
        return Err(CoreSessionErrorV1);
    }
    text.push_str(body);
    original.check_current().map_err(|_| CoreSessionErrorV1)?;
    Ok(Preview {
        draft: Zeroizing::new(*draft),
        conversation: Zeroizing::new(*conversation),
        body: text,
        _memory: memory,
    })
}
pub(in crate::core_session) struct Completion {
    number: u64,
    preview: Preview,
    constraints: [Option<channel::TlsOutputConstraintV1>; 3],
    retained: channel::TlsOutputConstraintV1,
    published: bool,
    released: bool,
    retiring: bool,
}
impl CoreMessageDraftResourcesV1 {
    fn check_for(&self, shared: &Rc<Shared>) -> Result<u64> {
        self.check_current()?;
        if !Rc::ptr_eq(&self.shared, shared) {
            return Err(CoreSessionErrorV1);
        }
        Ok(self.pending.number)
    }
}
impl LinuxCoreSessionV1 {
    /// Record only the fixed endpoint's retained draft under its original request.
    /// This validates core bookkeeping, not native provenance. The endpoint keeps
    /// its actual data, work/resources and four independently charged restrictions
    /// alive through delivery and ACK/release/drain collection. No ordinary
    /// dispatcher installs this path, and preparation grants no sending authority.
    /// # Errors
    /// Foreign/repeated/released work, altered names/text, budget or guard failure
    /// closes the core without a partial successful completion.
    pub fn record_owned_draft_completion(
        &mut self,
        resources: &CoreMessageDraftResourcesV1,
        view: &UntrustedViewV1<'_>,
        mut constraints: [channel::TlsOutputConstraintV1; 4],
    ) -> Result<()> {
        self.run(|state| {
            let shared = state.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
            let number = resources.check_for(shared)?;
            let index = state.index(number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if state.draft_completion.is_some()
                || state.unlock_retiring
                || request.command != CommandKindV1::PrepareDraft
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
                || resources.pending.completed.get()
                || resources.fences_issued.get() != 4
            {
                return Err(CoreSessionErrorV1);
            }
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            let p = &resources.pending;
            let preview = capture(
                &p.original,
                &p.draft,
                &p.input.conversation,
                &p.input.body,
                view,
            )?;
            preview.with_view(|payload| {
                let envelope = UntrustedResponseEnvelopeV1::new(
                    &state.attachment,
                    UntrustedResponseV1::ViewDelivery {
                        control_number: u64::MAX,
                        view_token: &request.view,
                        projection_generation: u64::MAX,
                        remaining_age_ms: 5_000,
                        payload,
                    },
                )
                .map_err(|_| CoreSessionErrorV1)?;
                encoded_response_len_v1(&envelope).map_err(|_| CoreSessionErrorV1)?;
                Ok(())
            })?;
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            resources.check_current()?;
            state.capture_snapshot(index)?;
            let request = state.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            let snapshot = request.snapshot.as_mut().ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(request.work_deadline);
            if p.completed.replace(true) {
                return Err(CoreSessionErrorV1);
            }
            let [terminal, ready, delivery, retained] = constraints;
            state.draft_completion = Some(Completion {
                number,
                preview,
                constraints: [Some(terminal), Some(ready), Some(delivery)],
                retained,
                published: false,
                released: false,
                retiring: false,
            });
            Ok(())
        })
    }
}
impl State {
    fn draft_pending(&self, number: u64) -> Result<Rc<Pending>> {
        let shared = self.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone()
            .ok_or(CoreSessionErrorV1)?;
        if pending.number != number {
            return Err(CoreSessionErrorV1);
        }
        Ok(pending)
    }
    pub(in crate::core_session) fn check_draft_completion(&mut self) -> Result<()> {
        let Some(c) = &mut self.draft_completion else {
            return Ok(());
        };
        c.retained.check_current().map_err(|_| CoreSessionErrorV1)?;
        let number = c.number;
        let published = c.published.then_some(!c.released);
        let pending = self.draft_pending(number)?;
        let shared = self.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check_pending(&pending)?;
        if !pending.completed.get()
            || !pending.resources_held.get()
            || pending.published.get() != published
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    pub(in crate::core_session) fn draft_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(c) = self
            .draft_completion
            .as_mut()
            .filter(|c| after.request() == Some(c.number))
        else {
            return Ok(None);
        };
        let index = match after {
            After::Terminal(_, true) => 0,
            After::Ready(_) => 1,
            After::Delivery(_, _) => 2,
            _ => return Ok(None),
        };
        c.constraints[index]
            .take()
            .map(Some)
            .ok_or(CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn draft_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let c = self
            .draft_completion
            .as_ref()
            .filter(|c| c.number == request && !c.published && !c.retiring)
            .ok_or(CoreSessionErrorV1)?;
        let mut output = c.preview.with_view(|payload| {
            Self::encode_parts(
                &mut self.storage,
                &self.attachment,
                UntrustedResponseV1::ViewDelivery {
                    control_number: control,
                    view_token: view,
                    projection_generation: generation,
                    remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                    payload,
                },
                BufferClassV1::Data,
                deadline,
                After::Delivery(request, control),
            )
        })?;
        output.constraint = self.draft_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }
    pub(in crate::core_session) fn publish_draft(&mut self, number: u64) -> Result<()> {
        self.check_draft_completion()?;
        let pending = self.draft_pending(number)?;
        let c = self
            .draft_completion
            .as_mut()
            .filter(|c| c.number == number && !c.published && !c.retiring)
            .ok_or(CoreSessionErrorV1)?;
        pending.published.set(Some(true));
        c.published = true;
        Ok(())
    }
    pub(in crate::core_session) fn draft_reference_count(&self) -> u16 {
        u16::from(
            self.draft_completion
                .as_ref()
                .is_some_and(|c| c.published && !c.released && !c.retiring),
        )
    }
    pub(in crate::core_session) fn draft_reference(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> bool {
        kind == ReferenceKindV1::Draft
            && self.draft_completion.as_ref().is_some_and(|c| {
                c.published && !c.released && !c.retiring && &*c.preview.draft == token
            })
    }
    pub(in crate::core_session) fn release_draft_reference(
        &mut self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if !self.draft_reference(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        self.check_draft_completion()?;
        let c = self.draft_completion.as_mut().ok_or(CoreSessionErrorV1)?;
        c.released = true;
        let number = c.number;
        self.draft_pending(number)?.published.set(Some(false));
        Ok(())
    }
    pub(in crate::core_session) fn collect_draft_completion(&mut self) -> Result<bool> {
        // The exact send barrier owns both-lane drain and original restrictions.
        // Ordinary ACK/release collection cannot overtake that transition.
        if self.send_output_retirement.is_some() {
            return Ok(false);
        }
        let Some(c) = &mut self.draft_completion else {
            return Ok(false);
        };
        let request = self
            .requests
            .iter()
            .flatten()
            .find(|r| r.number == c.number);
        let acknowledged = request.is_none();
        let delivering = self
            .data
            .as_ref()
            .is_some_and(|d| matches!(d.after,After::Delivery(n,_) if n==c.number));
        if (!c.published && !delivering && request.is_none_or(|r| r.snapshot.is_none()))
            || (c.published && acknowledged && c.released)
        {
            c.retiring = true;
        }
        if !c.retiring
            || self
                .data
                .as_ref()
                .is_some_and(|d| d.after.request() == Some(c.number))
            || !self
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
        {
            return Ok(false);
        }
        let number = c.number;
        let pending = self.draft_pending(number)?;
        pending.published.set(None);
        pending.retired_normally.set(true);
        pending.retired.set(true);
        self.draft_completion = None;
        Ok(true)
    }

    pub(in crate::core_session) fn begin_draft_send_retirement(
        &mut self,
        number: u64,
    ) -> Result<()> {
        self.check_draft_completion()?;
        let c = self.draft_completion.as_mut().ok_or(CoreSessionErrorV1)?;
        if c.number != number || !c.published || c.released || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        c.released = true;
        c.retiring = true;
        self.draft_pending(number)?.published.set(Some(false));
        Ok(())
    }

    // Called only after the exact send barrier checked both encrypted lanes.
    // Keep the original work/resources and private input, revoke public draft use.
    pub(in crate::core_session) fn finish_draft_send_retirement(
        &mut self,
        number: u64,
    ) -> Result<()> {
        self.check_draft_completion()?;
        let c = self.draft_completion.as_ref().ok_or(CoreSessionErrorV1)?;
        if c.number != number || !c.published || !c.released || !c.retiring {
            return Err(CoreSessionErrorV1);
        }
        let pending = self.draft_pending(number)?;
        pending.published.set(None);
        pending.retired_normally.set(true);
        pending.retired.set(true);
        self.draft_completion = None;
        Ok(())
    }
}

#[cfg(test)]
mod projection_tests {
    use super::*;
    use crate::core_session::tests::{close_and_check, fixture};

    fn view<'a>(
        draft: &'a [u8; 16],
        conversation: &'a [u8; 16],
        body: &'a str,
    ) -> UntrustedViewV1<'a> {
        UntrustedViewV1::DraftPreview {
            draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, draft).unwrap(),
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, conversation)
                .unwrap(),
            body,
        }
    }
    #[test]
    fn draft_preview_copy_is_literal_precharged_and_freed_independently() {
        for body in [
            String::from("é e\u{301}\0 <b>literal</b>"),
            "é".repeat(MAX_DRAFT_BYTES_V1 / 2),
        ] {
            let (pool, mut core, mut client) = fixture();
            let original = core
                .state
                .as_mut()
                .unwrap()
                .storage
                .copy_from(BufferClassV1::Data, b"request")
                .unwrap();
            let before = pool.test_usage();
            let preview = capture(
                &original,
                &[3; 16],
                &[4; 16],
                &body,
                &view(&[3; 16], &[4; 16], &body),
            )
            .unwrap();
            assert!(pool.test_usage().0 >= before.0 + MAX_DRAFT_BYTES_V1);
            preview
                .with_view(|received| {
                    let UntrustedViewV1::DraftPreview {
                        draft,
                        conversation,
                        body: actual,
                    } = received
                    else {
                        panic!("wrong preview")
                    };
                    assert_eq!(draft.opaque(), &[3; 16]);
                    assert_eq!(conversation.opaque(), &[4; 16]);
                    assert_eq!(actual, body);
                    Ok(())
                })
                .unwrap();
            drop(preview);
            assert_eq!(pool.test_usage(), before);
            drop(original);
            close_and_check(&pool, &mut core, &mut client);
        }
    }
    #[test]
    fn draft_preview_rejects_changed_names_text_kind_and_bounds_without_partial_charge() {
        let (pool, mut core, mut client) = fixture();
        let original = core
            .state
            .as_mut()
            .unwrap()
            .storage
            .copy_from(BufferClassV1::Data, b"request")
            .unwrap();
        let before = pool.test_usage();
        let oversized = "x".repeat(MAX_DRAFT_BYTES_V1 + 1);
        for wrong in 0..7 {
            let (draft, conversation, body) = match wrong {
                0 => ([5; 16], [4; 16], "literal"),
                1 => ([3; 16], [5; 16], "literal"),
                2 => ([3; 16], [4; 16], "changed"),
                3 => ([3; 16], [4; 16], ""),
                4 => ([3; 16], [4; 16], oversized.as_str()),
                _ => ([3; 16], [4; 16], "literal"),
            };
            let mut candidate = view(&draft, &conversation, body);
            if wrong == 5 {
                candidate = UntrustedViewV1::DraftPreview {
                    draft: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &draft)
                        .unwrap(),
                    conversation: UntrustedReferenceV1::new(
                        ReferenceKindV1::Conversation,
                        &conversation,
                    )
                    .unwrap(),
                    body,
                };
            }
            if wrong == 6 {
                candidate = UntrustedViewV1::Conversation {
                    conversation: UntrustedReferenceV1::new(
                        ReferenceKindV1::Conversation,
                        &conversation,
                    )
                    .unwrap(),
                    contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &draft).unwrap(),
                };
            }
            let expected = if wrong == 3 || wrong == 4 {
                body
            } else {
                "literal"
            };
            assert!(capture(&original, &[3; 16], &[4; 16], expected, &candidate).is_err());
            assert_eq!(pool.test_usage(), before);
        }
        assert!(
            capture(
                &original,
                &[3; 16],
                &[3; 16],
                "literal",
                &view(&[3; 16], &[3; 16], "literal")
            )
            .is_err()
        );
        drop(original);
        close_and_check(&pool, &mut core, &mut client);
    }
    #[test]
    fn draft_preview_budget_exhaustion_leaves_no_copy_or_partial_charge() {
        let (pool, mut core, mut client) = fixture();
        let original = core
            .state
            .as_mut()
            .unwrap()
            .storage
            .copy_from(BufferClassV1::Data, b"request")
            .unwrap();
        let mut charges = std::vec::Vec::new();
        while let Ok(charge) = original.charge_core_work_metadata(1024) {
            charges.push(charge);
        }
        let before = pool.test_usage();
        assert!(
            capture(
                &original,
                &[3; 16],
                &[4; 16],
                "literal",
                &view(&[3; 16], &[4; 16], "literal")
            )
            .is_err()
        );
        assert_eq!(pool.test_usage(), before);
        drop(charges);
        drop(original);
        close_and_check(&pool, &mut core, &mut client);
    }
}
