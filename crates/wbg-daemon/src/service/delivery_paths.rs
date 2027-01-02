//! Short-lived observations for DMs with multiple authorized entry routers.

use std::collections::HashMap;
use std::time::{Duration, Instant};

type Router = [u8; 32];
pub(super) enum Ingress {
    Normal,
    Independent,
    Forward {
        preferred: Option<Router>,
        required: bool,
    },
}
const WINDOW: Duration = Duration::from_secs(600);
const LIMIT: usize = 256;

/// Only the unlocked session sees these hints. A missing receipt by itself
/// says nothing about a router, since the recipient could simply be offline.
#[derive(Default)]
pub(super) struct DeliveryPaths {
    pending: HashMap<String, (Router, bool, Instant)>,
    recovered: HashMap<String, (Router, u8, Instant)>,
}

impl DeliveryPaths {
    pub(super) fn preferred(&self, peer: &str, now: Instant) -> Option<Router> {
        let &(key, confirmations, seen) = self.recovered.get(peer)?;
        (confirmations >= 2 && now.duration_since(seen) < WINDOW).then_some(key)
    }

    pub(super) fn attempted(&mut self, id: &str, key: Router, now: Instant) {
        let previous = self.pending.remove(id);
        let changed = previous.is_some_and(|(last, switched, seen)| {
            now.duration_since(seen) < WINDOW && (switched || last != key)
        });
        if self.pending.len() >= LIMIT {
            self.pending
                .retain(|_, (_, _, seen)| now.duration_since(*seen) < WINDOW);
        }
        if self.pending.len() < LIMIT {
            self.pending.insert(id.to_owned(), (key, changed, now));
        }
    }

    pub(super) fn stored(&mut self, id: &str) {
        // A second offline replica cannot tell us which path is better.
        self.pending.remove(id);
    }

    // The last path is a hint, not proof of which packet arrived. Require
    // two separate confirmed recoveries and never change routing permissions.
    pub(super) fn confirmed(&mut self, peer: &str, id: &str, now: Instant) {
        let Some((key, changed, attempted)) = self.pending.remove(id) else {
            return;
        };
        if now.duration_since(attempted) >= WINDOW {
            return;
        }
        let previous = self
            .recovered
            .get(peer)
            .filter(|(last, _, seen)| *last == key && now.duration_since(*seen) < WINDOW);
        if !changed {
            if previous.is_none() {
                self.recovered.remove(peer);
            }
            return;
        }
        let confirmations = previous.map_or(1, |(_, n, _)| n.saturating_add(1));
        if self.recovered.len() >= LIMIT {
            self.recovered
                .retain(|_, (_, _, seen)| now.duration_since(*seen) < WINDOW);
        }
        if self.recovered.len() < LIMIT || self.recovered.contains_key(peer) {
            self.recovered
                .insert(peer.to_owned(), (key, confirmations, now));
        }
    }
}

/// Pair the first two recipient entries with two other live routers when
/// possible. These are preferences only. Forwarding still needs a live check.
pub(super) fn separate_ingress(live: &[Router], entries: &[Router]) -> Option<[Router; 2]> {
    let [first, second, ..] = entries else {
        return None;
    };
    let mut remaining = live
        .iter()
        .copied()
        .filter(|id| id != first && id != second);
    let one = remaining.next()?;
    let two = remaining.find(|id| *id != one)?;
    Some([one, two])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feedback_requires_confirmed_recoveries_and_expires() {
        let now = Instant::now();
        let mut paths = DeliveryPaths::default();
        for id in ["offline1", "offline2"] {
            paths.attempted(id, [1; 32], now);
            paths.attempted(id, [2; 32], now);
            paths.stored(id);
            paths.confirmed("Bob", id, now);
        }
        assert_eq!(paths.preferred("Bob", now), None);
        for id in ["one", "two"] {
            paths.attempted(id, [1; 32], now);
            paths.attempted(id, [2; 32], now);
            assert_eq!(paths.preferred("Bob", now), None);
            paths.confirmed("Bob", id, now);
            paths.confirmed("Bob", id, now);
        }
        assert_eq!(paths.preferred("Bob", now), Some([2; 32]));
        assert_eq!(paths.preferred("Alice", now), None);
        assert_eq!(paths.preferred("Bob", now + WINDOW), None);
    }

    #[test]
    fn separate_entries_need_two_other_distinct_routers() {
        let [a, b, c, d] = [1, 2, 3, 4].map(|i| [i; 32]);
        assert_eq!(separate_ingress(&[a, b, c, c], &[a, b]), None);
        assert_eq!(separate_ingress(&[d, a, b, c], &[a, b, c, d]), Some([d, c]));
    }
}
