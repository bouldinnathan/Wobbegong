//! Short-lived observations for DMs with multiple authorized entry routers.

use std::collections::HashMap;
use std::time::{Duration, Instant};

type Router = [u8; 32];
pub(super) enum Ingress {
    Normal,
    Independent,
    Forward {
        preferred: Option<[Router; 2]>,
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

/// Local observations only. A good score never replaces a live forwarding
/// check or an authenticated receipt from the recipient.
#[derive(Default)]
pub(super) struct ForwardingScores {
    samples: HashMap<(Router, Router), (u32, Instant)>,
}

impl ForwardingScores {
    fn recent(&self, pair: (Router, Router), now: Instant) -> Option<u32> {
        let &(cost, seen) = self.samples.get(&pair)?;
        (now.duration_since(seen) < WINDOW).then_some(cost)
    }

    pub(super) fn observe(
        &mut self,
        pair: (Router, Router),
        elapsed: Duration,
        available: bool,
        now: Instant,
    ) {
        if self.samples.len() >= LIMIT && !self.samples.contains_key(&pair) {
            self.samples
                .retain(|_, (_, seen)| now.duration_since(*seen) < WINDOW);
            if self.samples.len() >= LIMIT {
                return;
            }
        }
        // Smooth successful checks in 25 ms bands. A failed check costs
        // more than an untried path, even when the rejection was immediate.
        let cost = if available {
            let sample = (elapsed.as_millis().min(2000) / 25) as u32;
            self.recent(pair, now)
                .map_or(sample, |old| (old + sample) / 2)
        } else {
            200
        };
        self.samples.insert(pair, (cost, now));
    }

    pub(super) fn separate_ingress(
        &self,
        live: &[Router],
        entries: [Router; 2],
        now: Instant,
    ) -> Option<[Router; 2]> {
        let [a, b] = entries;
        let cost = |first, last| self.recent((first, last), now).unwrap_or(100);
        let best = |entry, exclude| {
            live.iter()
                .copied()
                .filter(|id| !entries.contains(id) && Some(*id) != exclude)
                .min_by_key(|id| cost(*id, entry))
        };
        // If both paths prefer the same first hop, try assigning it to
        // either entry. This stays linear in the number of live routers.
        let first = best(a, None)?;
        let second = best(b, None)?;
        if first != second {
            return Some([first, second]);
        }
        let other_a = best(a, Some(first))?;
        let other_b = best(b, Some(first))?;
        if cost(other_a, a) + cost(first, b) < cost(first, a) + cost(other_b, b) {
            Some([other_a, first])
        } else {
            Some([first, other_b])
        }
    }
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
        let [a, b, c, d, e] = [1, 2, 3, 4, 5].map(|i| [i; 32]);
        let now = Instant::now();
        let mut scores = ForwardingScores::default();
        assert_eq!(scores.separate_ingress(&[a, b, c, c], [a, b], now), None);
        let live = [a, b, c, d, e];
        for (pair, ms) in [((c, a), 50), ((c, b), 25), ((d, a), 100), ((e, b), 300)] {
            scores.observe(pair, Duration::from_millis(ms), true, now);
        }
        assert_eq!(scores.separate_ingress(&live, [a, b], now), Some([d, c]));
        scores.observe((c, b), Duration::ZERO, false, now);
        assert_eq!(scores.separate_ingress(&live, [a, b], now), Some([c, e]));
        assert_eq!(
            scores.separate_ingress(&live, [a, b], now + WINDOW),
            Some([c, d])
        );
    }
}
