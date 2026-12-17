//! Fixed first-Linux contact time policy; local OS time, never network attestation.
use super::{
    REFUSED, Result, checked,
    clock::{Clock, SECOND},
};
use crate::{
    ExpiryBucket,
    integration_evidence::{ClientContactCandidateV1, ContactInviteRequestV1},
};
use std::time::Instant;
use wobbegong_secure_identity::{ExpiringContactInviteV1, InviteDirectionV1};

// Signed contact expiry is an exclusive five-minute Unix boundary for this
// native profile. Generic identity/carrier bucket APIs retain their own contracts.
const BUCKET: u64 = 300 * SECOND;
const ISSUE_BUCKETS: u64 = 12;
// Read intervals account for scheduler delay. This extra allowance admits small
// clock corrections, but never any observed backwards realtime sample.
const DRIFT: u64 = 2 * SECOND;

#[derive(Clone, Copy)]
struct Sample {
    wall: u64,
    before: u64,
    after: u64,
}
impl Sample {
    fn checked(self) -> Result<Self> {
        if self.before > self.after || self.wall < BUCKET {
            return Err(REFUSED);
        }
        Ok(self)
    }
}
struct Timeline {
    first: Sample,
    last: Sample,
    failed: bool,
}
impl Timeline {
    fn new(sample: Sample) -> Result<Self> {
        let sample = sample.checked()?;
        Ok(Self {
            first: sample,
            last: sample,
            failed: false,
        })
    }
    fn observe(&mut self, next: Sample) -> Result<u64> {
        let result = (|| {
            let next = next.checked()?;
            if self.failed || next.wall < self.last.wall || next.before < self.last.after {
                return Err(REFUSED);
            }
            let wall = next.wall.checked_sub(self.first.wall).ok_or(REFUSED)?;
            let earliest = next.before.checked_sub(self.first.after).ok_or(REFUSED)?;
            let latest = next.after.checked_sub(self.first.before).ok_or(REFUSED)?;
            if wall.checked_add(DRIFT).ok_or(REFUSED)? < earliest
                || wall > latest.checked_add(DRIFT).ok_or(REFUSED)?
            {
                return Err(REFUSED);
            }
            self.last = next;
            Ok(next.wall / BUCKET)
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

/// A concrete OS sampler under its original BOOTTIME/process/namespace ceiling.
/// No caller bucket, replacement clock, refresh operation or UTC proof is exposed.
pub(crate) struct ContactTime {
    clock: Clock,
    timeline: Timeline,
    failed: bool,
}
impl ContactTime {
    pub(crate) fn new(deadline: Instant) -> Result<Self> {
        let mut clock = Clock::new(deadline)?;
        // This object is not a child bootstrap; it has the existing operation cap.
        clock.ready()?;
        let first = Self::sample(&mut clock)?;
        Ok(Self {
            clock,
            timeline: Timeline::new(first)?,
            failed: false,
        })
    }
    fn sample(clock: &mut Clock) -> Result<Sample> {
        let (wall, before, after) = clock.sample_realtime()?;
        Sample {
            wall,
            before,
            after,
        }
        .checked()
    }
    pub(crate) fn bucket(&mut self) -> Result<u64> {
        let result = (|| {
            if self.failed {
                return Err(REFUSED);
            }
            self.timeline.observe(Self::sample(&mut self.clock)?)
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    pub(crate) fn check(&mut self) -> Result<()> {
        self.bucket().map(|_| ())
    }
    pub(crate) fn check_candidate(
        &mut self,
        candidate: &ClientContactCandidateV1,
        direction: InviteDirectionV1,
    ) -> Result<()> {
        let result = self
            .bucket()
            .and_then(|bucket| checked(candidate.check_context(direction, bucket)));
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    // Called only after the concrete prompt receipt is checked against these
    // exact inputs. Returning identity data cannot replace that retained receipt.
    pub(crate) fn verify_candidate(
        &mut self,
        candidate: &ClientContactCandidateV1,
        direction: InviteDirectionV1,
    ) -> Result<wobbegong_secure_identity::VerifiedContact> {
        let result = (|| {
            let verified = checked(candidate.verify_at(direction, self.bucket()?))?;
            self.check_candidate(candidate, direction)?;
            Ok(verified)
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    pub(crate) fn invitation(
        &mut self,
        direction: InviteDirectionV1,
    ) -> Result<ContactInviteRequestV1> {
        let current = self.bucket()?;
        let expiry = current.checked_add(ISSUE_BUCKETS).ok_or(REFUSED)?;
        checked(ContactInviteRequestV1::new(
            checked(ExpiryBucket::new(current))?,
            checked(ExpiryBucket::new(expiry))?,
            direction,
        ))
    }
    pub(crate) fn check_issued(
        &mut self,
        invite: &ExpiringContactInviteV1,
        request: ContactInviteRequestV1,
    ) -> Result<()> {
        let result = (|| {
            let bucket = self.bucket()?;
            if invite.direction() != request.direction()
                || invite.expiry_bucket() != request.expiry_bucket().get()
                || invite.expiry_bucket() <= bucket
            {
                return Err(REFUSED);
            }
            checked(invite.check_signature())?;
            if invite.expiry_bucket() <= self.bucket()? {
                return Err(REFUSED);
            }
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

#[cfg(test)]
#[path = "invite_time_tests.rs"]
mod tests;
