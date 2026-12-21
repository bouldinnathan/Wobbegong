//! Host-private history and an optional live window for the linked controller.
//! No message, account or peer identifiers and no credit.
//! The owner mutex serializes checkpoints against local and remote unlinking.
use super::*;
use wbg_overlay::node::RouterTraffic;
use wbg_overlay::packet::SharedRouterTraffic;
use wbg_vault::blockstore::RouterTrafficDay;

const CHECKPOINT: Duration = Duration::from_secs(60);
const DAY_MS: u64 = 86_400_000;
pub(super) const SHARE_SECONDS: u64 = 3600;

struct SharingWindow {
    baseline: Snapshot,
    started: Instant,
    wall_start: SystemTime,
}

impl SharingWindow {
    fn elapsed(&self) -> Option<u64> {
        // Suspend can stop the monotonic clock. Expire on either clock,
        // including a wall clock that moved behind the original start.
        let wall = self.wall_start.elapsed().ok()?;
        let seconds = self.started.elapsed().max(wall).as_secs();
        (seconds < SHARE_SECONDS).then_some(seconds)
    }
}

#[derive(Default)]
pub(super) struct History {
    media: MediaTotals,
    saved: Snapshot,
    sharing: Option<SharingWindow>,
    next_save: Option<Instant>,
    incomplete: bool,
}

#[derive(Clone, Copy, Default)]
struct MediaTotals {
    stored: u64,
    stored_bytes: u64,
    reads: u64,
    read_bytes: u64,
}

#[derive(Clone, Copy, Default)]
struct Snapshot {
    messages: RouterTraffic,
    media: MediaTotals,
}

fn delta(snapshot: Snapshot, baseline: Snapshot, day: u64, claimed: bool) -> RouterTrafficDay {
    let (now, before) = (snapshot.messages, baseline.messages);
    let (media, saved) = (snapshot.media, baseline.media);
    RouterTrafficDay {
        day,
        claimed,
        accepted: now.accepted.saturating_sub(before.accepted),
        forwarded: now.forwarded.saturating_sub(before.forwarded),
        forwarded_bytes: now.forwarded_bytes.saturating_sub(before.forwarded_bytes),
        mailbox_written: now.mailbox_written.saturating_sub(before.mailbox_written),
        mailbox_collected: now
            .mailbox_collected
            .saturating_sub(before.mailbox_collected),
        expired: now.expired.saturating_sub(before.expired),
        evicted: now.evicted.saturating_sub(before.evicted),
        replicas_stored: media.stored.saturating_sub(saved.stored),
        replica_bytes_stored: media.stored_bytes.saturating_sub(saved.stored_bytes),
        replica_chunks_read: media.reads.saturating_sub(saved.reads),
        replica_bytes_read: media.read_bytes.saturating_sub(saved.read_bytes),
    }
}

fn totals(row: &RouterTrafficDay) -> Value {
    json!({
        "accepted": row.accepted,
        "forwarded": row.forwarded,
        "forwarded_bytes": row.forwarded_bytes,
        "mailbox_written": row.mailbox_written,
        "mailbox_collected": row.mailbox_collected,
        "expired": row.expired,
        "evicted": row.evicted,
        "replicas_stored": row.replicas_stored,
        "replica_bytes_stored": row.replica_bytes_stored,
        "replica_chunks_read": row.replica_chunks_read,
        "replica_bytes_read": row.replica_bytes_read,
    })
}

impl History {
    pub(super) fn start_sharing(&mut self, core: &DaemonCore) -> Result<()> {
        if self.sharing_seconds_left() > 0 {
            return Err(DaemonError::Conflict(
                "traffic sharing is already active".into(),
            ));
        }
        self.sharing = Some(SharingWindow {
            baseline: self.snapshot(core),
            started: Instant::now(),
            wall_start: SystemTime::now(),
        });
        Ok(())
    }

    pub(super) fn stop_sharing(&mut self) {
        self.sharing = None;
    }

    #[cfg(test)]
    pub(super) fn simulate_suspension(&mut self) {
        self.sharing.as_mut().unwrap().wall_start -= Duration::from_secs(SHARE_SECONDS);
    }

    pub(super) fn sharing_seconds_left(&mut self) -> u64 {
        if let Some(elapsed) = self.sharing.as_ref().and_then(SharingWindow::elapsed) {
            return SHARE_SECONDS - elapsed;
        }
        self.stop_sharing();
        0
    }

    pub(super) fn shared_report(&mut self, core: &DaemonCore) -> Result<RouterResponse> {
        let snapshot = self.snapshot(core);
        let left = self.sharing_seconds_left();
        let window = self.sharing.as_ref().ok_or_else(forbidden)?;
        // Never serve saved day rows, the local checkpoint or the mailbox backlog.
        let counts = delta(snapshot, window.baseline, 0, true);
        Ok(RouterResponse::Traffic {
            elapsed_seconds: SHARE_SECONDS - left,
            traffic: SharedRouterTraffic {
                forwarded: counts.forwarded,
                forwarded_bytes: counts.forwarded_bytes,
                mailbox_collected: counts.mailbox_collected,
                replicas_stored: counts.replicas_stored,
                replica_bytes_stored: counts.replica_bytes_stored,
                replica_chunks_read: counts.replica_chunks_read,
                replica_bytes_read: counts.replica_bytes_read,
            },
        })
    }

    fn snapshot(&self, core: &DaemonCore) -> Snapshot {
        Snapshot {
            messages: core.overlay.router_traffic(),
            media: self.media,
        }
    }

    fn store(
        &mut self,
        core: &DaemonCore,
        snapshot: Snapshot,
        day: u64,
        claimed: bool,
    ) -> Result<()> {
        self.next_save = Some(Instant::now() + CHECKPOINT);
        core.blockstore
            .add_router_traffic(delta(snapshot, self.saved, day, claimed))?;
        self.saved = snapshot;
        Ok(())
    }

    pub(super) fn change_owner(&mut self, core: &DaemonCore, previously_claimed: bool) {
        self.stop_sharing();
        let snapshot = self.snapshot(core);
        if self
            .store(core, snapshot, unix_ms() / DAY_MS, previously_claimed)
            .is_err()
        {
            // A full disk must never stop revocation. Don't assign an unsaved
            // interval to the next owner or imply that all work was recorded.
            self.saved = snapshot;
            self.incomplete = true;
        }
    }
}

impl DaemonCore {
    // Only take the owner lock once staging and blockstore operations return.
    // Counts are local observations and never change a storage response.
    pub(crate) fn record_replica_commit(&self, bytes: u64) {
        if let Ok(mut owner) = self.locked_owner() {
            let media = &mut owner.traffic.media;
            media.stored = media.stored.saturating_add(1);
            media.stored_bytes = media.stored_bytes.saturating_add(bytes);
        }
    }

    pub(crate) fn record_replica_read(&self, bytes: u64) {
        if let Ok(mut owner) = self.locked_owner() {
            let media = &mut owner.traffic.media;
            media.reads = media.reads.saturating_add(1);
            media.read_bytes = media.read_bytes.saturating_add(bytes);
        }
    }

    pub(crate) fn checkpoint_router_traffic(&self, force: bool) {
        let Ok(mut owner) = self.locked_owner() else {
            return;
        };
        if !force
            && owner
                .traffic
                .next_save
                .is_some_and(|due| Instant::now() < due)
        {
            return;
        }
        let claimed = owner.controller.is_some();
        let now = owner.traffic.snapshot(self);
        // On failure keep the baseline for a later retry. Diagnostic writes
        // must not disable the router or block service shutdown.
        if owner
            .traffic
            .store(self, now, unix_ms() / DAY_MS, claimed)
            .is_err()
        {
            owner.traffic.incomplete = true;
        }
    }

    pub(crate) async fn router_traffic_report(&self) -> Result<Value> {
        if !self.config.relay_enabled {
            return Err(forbidden());
        }
        let (pending, _, _) = self.overlay.mailbox_counts().await;
        let mut owner = self.locked_owner()?;
        let claimed = owner.controller.is_some();
        let now = owner.traffic.snapshot(self);
        let day = unix_ms() / DAY_MS;
        owner.traffic.store(self, now, day, claimed)?;
        let mut days = Vec::new();
        for row in self.blockstore.router_traffic_days(day)? {
            let mut entry = totals(&row);
            entry["utc_days_ago"] = json!(day.saturating_sub(row.day));
            entry["claimed"] = json!(row.claimed);
            days.push(entry);
        }
        Ok(json!({
            "claimed": claimed,
            "sharing_seconds_left": owner.traffic.sharing_seconds_left(),
            "mailbox_pending": pending,
            "since_start": totals(&delta(now, Snapshot::default(), day, claimed)),
            "daily": days,
            "history_incomplete_since_start": owner.traffic.incomplete,
            "verified_for_credit": false,
            "recipient_delivery": "visible_only_to_endpoints",
        }))
    }
}
