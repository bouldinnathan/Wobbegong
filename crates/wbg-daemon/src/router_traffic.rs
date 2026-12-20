//! Host-private estimates. No message, account or peer identifiers and no credit.
//! The owner mutex serializes checkpoints against local and remote unlinking.
use super::*;
use wbg_overlay::node::RouterTraffic;
use wbg_vault::blockstore::RouterTrafficDay;

const CHECKPOINT: Duration = Duration::from_secs(60);
const DAY_MS: u64 = 86_400_000;

#[derive(Default)]
pub(super) struct History {
    saved: RouterTraffic,
    next_save: Option<Instant>,
    incomplete: bool,
}

fn delta(now: RouterTraffic, before: RouterTraffic, day: u64, claimed: bool) -> RouterTrafficDay {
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
    })
}

impl History {
    fn store(
        &mut self,
        core: &DaemonCore,
        snapshot: RouterTraffic,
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
        let snapshot = core.overlay.router_traffic();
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
        let now = self.overlay.router_traffic();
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
        let now = self.overlay.router_traffic();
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
            "mailbox_pending": pending,
            "since_start": totals(&delta(now, RouterTraffic::default(), day, claimed)),
            "daily": days,
            "history_incomplete_since_start": owner.traffic.incomplete,
            "verified_for_credit": false,
            "recipient_delivery": "visible_only_to_endpoints",
        }))
    }
}
