//! Private native configuration binding, never a GUI provider or native permit.
use super::{CoreSessionErrorV1, Result, tokens::Tokens};
use contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    response::{ProfileEntriesV1, ProfileEntryV1, UntrustedViewV1},
};
use profiles::{
    NativeProfileAttachmentV1, NativeProfileAttachmentWatchV1, ProfileSelectionV1, ProfileSlotV1,
};
use std::rc::Rc;
use zeroize::Zeroizing;

pub(super) struct Profiles {
    owner: Option<NativeProfileAttachmentV1>,
    watch: Rc<NativeProfileAttachmentWatchV1>,
    selected: Option<ProfileSlotV1>,
    selection_revision: Option<u64>,
    transition: bool,
    work_enabled: bool,
    configured: [bool; 4],
    references: [Option<Zeroizing<[u8; 16]>>; 4],
    published: [bool; 4],
}

impl Profiles {
    pub(super) fn new(owner: NativeProfileAttachmentV1, issuer: &mut Tokens) -> Result<Self> {
        let configured = owner.configured_slots().map_err(|_| CoreSessionErrorV1)?;
        if owner.selection().map_err(|_| CoreSessionErrorV1)?.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let mut references = core::array::from_fn(|_| None);
        for (i, configured) in configured.iter().enumerate() {
            if *configured {
                references[i] = Some(issuer.issue()?);
            }
        }
        let value = Self {
            watch: Rc::new(owner.observe_lifetime().map_err(|_| CoreSessionErrorV1)?),
            owner: Some(owner),
            selected: None,
            selection_revision: None,
            transition: false,
            work_enabled: false,
            configured,
            references,
            published: [false; 4],
        };
        value.check()?;
        Ok(value)
    }

    pub(super) fn check(&self) -> Result<()> {
        let observed = self.watch.observe().map_err(|_| CoreSessionErrorV1)?;
        if observed.configured_slots() != self.configured {
            return Err(CoreSessionErrorV1);
        }
        if let Some(owner) = &self.owner {
            if !self
                .watch
                .observes_owner(owner)
                .map_err(|_| CoreSessionErrorV1)?
                || observed.selection().is_some()
                || self.selected.is_some()
                || self.selection_revision.is_some()
            {
                return Err(CoreSessionErrorV1);
            }
        } else if !self.work_enabled
            || (!self.transition
                && (observed.selection().map(ProfileSelectionV1::slot) != self.selected
                    || self.selection_revision != Some(observed.selection_revision())))
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    pub(super) fn enable_work(&mut self) -> Result<()> {
        self.check()?;
        self.work_enabled = true;
        Ok(())
    }
    pub(super) fn work_enabled(&self) -> bool {
        self.work_enabled
    }
    pub(super) fn work_watch(&self) -> Result<Rc<NativeProfileAttachmentWatchV1>> {
        self.check()?;
        Ok(Rc::clone(&self.watch))
    }
    pub(super) fn observation_selection(&self) -> Result<Option<ProfileSelectionV1>> {
        self.check()?;
        if !self.work_enabled || self.transition || self.owner.is_some() {
            return Ok(None);
        }
        Ok(self
            .watch
            .observe()
            .map_err(|_| CoreSessionErrorV1)?
            .selection())
    }
    pub(super) fn resolve(&self, token: &[u8; 16]) -> Result<Option<ProfileSlotV1>> {
        self.check()?;
        Ok(self.references.iter().enumerate().find_map(|(i, value)| {
            (self.published[i] && value.as_deref() == Some(token)).then_some(
                [
                    ProfileSlotV1::One,
                    ProfileSlotV1::Two,
                    ProfileSlotV1::Three,
                    ProfileSlotV1::Four,
                ][i],
            )
        }))
    }
    pub(super) fn begin_work(&mut self) -> Result<Option<NativeProfileAttachmentV1>> {
        self.check()?;
        if !self.work_enabled || self.transition {
            return Err(CoreSessionErrorV1);
        }
        self.transition = true;
        self.references = core::array::from_fn(|_| None);
        self.published = [false; 4];
        Ok(self.owner.take())
    }
    pub(super) fn check_selection(&self, slot: ProfileSlotV1) -> Result<()> {
        self.check()?;
        if self
            .watch
            .observe()
            .map_err(|_| CoreSessionErrorV1)?
            .selection()
            .map(ProfileSelectionV1::slot)
            != Some(slot)
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    pub(super) fn finish_selection(&mut self, slot: ProfileSlotV1) -> Result<()> {
        self.check_selection(slot)?;
        // The slot description can compare equal after release/reselection.
        // Only this explicitly completed transition may pin the new lifetime.
        let observed = self.watch.observe().map_err(|_| CoreSessionErrorV1)?;
        self.selected = Some(slot);
        self.selection_revision = Some(observed.selection_revision());
        self.transition = false;
        self.check()
    }
    pub(super) fn return_unselected(&mut self, owner: NativeProfileAttachmentV1) -> Result<()> {
        if !self.transition
            || !self
                .watch
                .observes_owner(&owner)
                .map_err(|_| CoreSessionErrorV1)?
            || owner.selection().map_err(|_| CoreSessionErrorV1)?.is_some()
        {
            return Err(CoreSessionErrorV1);
        }
        self.owner = Some(owner);
        self.selected = None;
        self.selection_revision = None;
        self.transition = false;
        self.check()
    }

    pub(super) fn check_unselected(&self) -> Result<()> {
        self.check()?;
        if self.transition || self.owner.is_none() || self.selected.is_some() {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    pub(super) fn count(&self) -> u8 {
        self.configured
            .iter()
            .fold(0, |total, value| total + u8::from(*value))
    }

    pub(super) fn reference_count(&self) -> u16 {
        self.published.iter().map(|v| u16::from(*v)).sum()
    }

    pub(super) fn replenish(&mut self, issuer: &mut Tokens) -> Result<()> {
        self.check()?;
        for (i, configured) in self.configured.iter().enumerate() {
            if *configured && self.references[i].is_none() {
                self.references[i] = Some(issuer.issue()?);
            }
        }
        Ok(())
    }

    pub(super) fn released_index(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<Option<usize>> {
        self.check()?;
        if kind != ReferenceKindV1::Profile {
            return Ok(None);
        }
        Ok(self.references.iter().enumerate().find_map(|(i, value)| {
            (self.published[i] && value.as_deref() == Some(token)).then_some(i)
        }))
    }

    pub(super) fn retire(&mut self, index: usize) -> Result<()> {
        self.check()?;
        if index >= self.references.len() || !self.published[index] {
            return Err(CoreSessionErrorV1);
        }
        self.references[index] = None;
        self.published[index] = false;
        Ok(())
    }

    pub(super) fn mark_published(&mut self) -> Result<()> {
        self.check()?;
        for (i, reference) in self.references.iter().enumerate() {
            if reference.is_some() {
                self.published[i] = true;
            }
        }
        Ok(())
    }

    pub(super) fn with_view<R>(
        &self,
        work: impl FnOnce(UntrustedViewV1<'_>) -> Result<R>,
    ) -> Result<R> {
        self.check()?;
        let Some(first) = self.references.iter().flatten().next() else {
            return work(UntrustedViewV1::ProfileList {
                entries: ProfileEntriesV1::new(&[]).map_err(|_| CoreSessionErrorV1)?,
            });
        };
        // Fixed four-entry stack scratch; unused entries never enter the view.
        // The initializer uses an actually issued reference, not a fixture token.
        let initial = || -> Result<ProfileEntryV1<'_>> {
            Ok(ProfileEntryV1 {
                profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, first)
                    .map_err(|_| CoreSessionErrorV1)?,
                ordinal: 1,
            })
        };
        let mut entries = [initial()?, initial()?, initial()?, initial()?];
        let mut count = 0;
        for (i, reference) in self.references.iter().enumerate() {
            if let Some(reference) = reference {
                entries[count] = ProfileEntryV1 {
                    profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, reference)
                        .map_err(|_| CoreSessionErrorV1)?,
                    ordinal: (i + 1).try_into().map_err(|_| CoreSessionErrorV1)?,
                };
                count += 1;
            }
        }
        work(UntrustedViewV1::ProfileList {
            entries: ProfileEntriesV1::new(&entries[..count]).map_err(|_| CoreSessionErrorV1)?,
        })
    }
}
