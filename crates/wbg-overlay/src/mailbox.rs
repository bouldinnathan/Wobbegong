//! Disk-backed and in-memory bounded FIFO `SealedEnvelope` tunnel mailbox store.
//!
//! When `mailbox_dir` is configured on a relay node (`relay_enabled == true`),
//! only canonical `WBG0` `SealedEnvelope` wire frames (`envelope.as_wire_bytes()`)
//! are persisted per `target_hop_pk` (`hex::encode(target_hop_pk)`) with `0700`
//! directory and `0600` file permissions on Unix. Zero plaintext touches disk,
//! and every reloaded frame is re-validated via [`SealedEnvelope::from_wire_bytes`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::envelope::{ENVELOPE_BUCKETS, SUITE_TAG, SealedEnvelope};
use crate::error::{OverlayError, Result};

/// Maximum queued `SealedEnvelope` frames buffered per target `hop_pk` on a blind relay.
pub const MAX_TUNNEL_MAILBOX_FRAMES: usize = 512;

/// Maximum total bytes across all persisted/queued relay tunnel mailboxes (`64 MiB`).
pub const MAX_TUNNEL_MAILBOX_DISK_BYTES: usize = 64 * 1024 * 1024;

/// Maximum distinct `hop_pk` mailboxes retained simultaneously on a blind relay.
pub(crate) const MAX_TUNNEL_MAILBOXES: usize = 1024;

const TMP_FILE_PREFIX: &str = ".tmp.";
// Keep the original opaque wire format. A queue expires after 30 idle days.
const MAX_MAILBOX_IDLE: Duration = Duration::from_secs(30 * 24 * 3600);

pub(crate) struct TunnelMailboxStore {
    mailbox_dir: Option<PathBuf>,
    per_hop: HashMap<[u8; 32], VecDeque<(u64, SealedEnvelope)>>,
    fifo_order: VecDeque<(u64, [u8; 32])>,
    next_seq: u64,
    total_bytes: usize,
    total_frames: usize,
    last_enqueue: HashMap<[u8; 32], SystemTime>,
    last_sweep: Option<SystemTime>,
    evictions: u64,
    expirations: u64,
}

impl TunnelMailboxStore {
    /// Opens a tunnel mailbox store, reloading and validating persisted `SealedEnvelope`
    /// frames from `mailbox_dir` when `relay_enabled` is `true`.
    pub(crate) fn open(mailbox_dir: Option<PathBuf>, relay_enabled: bool) -> Result<Self> {
        let active_dir = if relay_enabled { mailbox_dir } else { None };
        let mut store = Self {
            mailbox_dir: active_dir,
            per_hop: HashMap::new(),
            fifo_order: VecDeque::new(),
            next_seq: 1,
            total_bytes: 0,
            total_frames: 0,
            last_enqueue: HashMap::new(),
            last_sweep: None,
            evictions: 0,
            expirations: 0,
        };

        if let Some(dir) = store.mailbox_dir.clone() {
            ensure_private_dir(&dir)?;
            store.reload_from_dir(&dir)?;
        }

        Ok(store)
    }

    /// Enqueues a `SealedEnvelope` for `target_hop_pk`, enforcing per-hop (`512` frames),
    /// hop-count (`1024`), and global `64 MiB` FIFO eviction limits, and syncing to disk
    /// if `mailbox_dir` is enabled.
    pub(crate) fn enqueue(&mut self, target_hop_pk: [u8; 32], envelope: SealedEnvelope) {
        let now = SystemTime::now();
        self.expire_if_idle(&target_hop_pk, now);
        let mut compacted_other_hops: Vec<[u8; 32]> = Vec::new();
        let target_compacted =
            self.enqueue_in_memory(target_hop_pk, envelope, &mut compacted_other_hops);
        self.last_enqueue.insert(target_hop_pk, now);

        if let Some(dir) = self.mailbox_dir.clone() {
            for other_hop in compacted_other_hops {
                self.compact(&dir, &other_hop);
            }
            if target_compacted || !hop_file_path(&dir, &target_hop_pk).exists() {
                self.compact(&dir, &target_hop_pk);
            } else if let Some((_, latest_env)) =
                self.per_hop.get(&target_hop_pk).and_then(VecDeque::back)
            {
                append_hop_frame(&dir, &target_hop_pk, latest_env.as_wire_bytes());
            }
        }
    }

    /// Captures the upper boundary of the currently queued batch.
    pub(crate) fn batch_end(&mut self, target: &[u8; 32]) -> Option<u64> {
        self.expire_if_idle(target, SystemTime::now());
        self.per_hop.get(target)?.back().map(|(seq, _)| *seq)
    }

    fn compact(&self, dir: &Path, hop: &[u8; 32]) {
        sync_hop_file(
            dir,
            hop,
            self.per_hop.get(hop),
            self.last_enqueue.get(hop).copied(),
        );
    }

    fn expire_if_idle(&mut self, hop: &[u8; 32], now: SystemTime) {
        if self.last_enqueue.get(hop).is_some_and(|time| {
            now.duration_since(*time)
                .is_ok_and(|age| age >= MAX_MAILBOX_IDLE)
        }) {
            if let Some(queue) = self.per_hop.remove(hop) {
                self.expirations = self.expirations.saturating_add(queue.len() as u64);
                self.total_frames -= queue.len();
                self.total_bytes -= queue
                    .iter()
                    .map(|(_, env)| env.bucket_size())
                    .sum::<usize>();
            }
            self.last_enqueue.remove(hop);
            if let Some(dir) = &self.mailbox_dir {
                remove_hop_file(dir, hop);
            }
            self.maybe_compact_fifo_index();
        }
    }

    pub(crate) fn maintenance(&mut self, now: SystemTime) -> (usize, u64, u64) {
        if !self.last_sweep.is_some_and(|last| {
            now.duration_since(last)
                .is_ok_and(|age| age < Duration::from_secs(60))
        }) {
            self.last_sweep = Some(now);
            for hop in self.last_enqueue.keys().copied().collect::<Vec<_>>() {
                self.expire_if_idle(&hop, now);
            }
        }
        (self.total_frames, self.evictions, self.expirations)
    }

    /// Copies a bounded group without removing it from disk or quota.
    pub(crate) fn batch_window(
        &self,
        target: &[u8; 32],
        after: u64,
        end: u64,
        limit: usize,
    ) -> Vec<(u64, SealedEnvelope)> {
        let Some(queue) = self.per_hop.get(target) else {
            return Vec::new();
        };
        let index = queue.partition_point(|(seq, _)| *seq <= after);
        queue
            .iter()
            .skip(index)
            .take(limit)
            .take_while(|(seq, _)| *seq <= end)
            .cloned()
            .collect()
    }

    /// Removes an acknowledged prefix while preserving any frames queued later.
    pub(crate) fn acknowledge_through(&mut self, target: &[u8; 32], end: u64) {
        let Some(queue) = self.per_hop.get_mut(target) else {
            return;
        };
        if queue.front().is_none_or(|(seq, _)| *seq > end) {
            return;
        }
        while queue.front().is_some_and(|(seq, _)| *seq <= end) {
            let (_, env) = queue.pop_front().expect("queued mailbox frame");
            self.total_bytes = self.total_bytes.saturating_sub(env.bucket_size());
            self.total_frames = self.total_frames.saturating_sub(1);
        }
        if queue.is_empty() {
            self.per_hop.remove(target);
            self.last_enqueue.remove(target);
        }
        if let Some(ref dir) = self.mailbox_dir {
            self.compact(dir, target);
        }
        self.maybe_compact_fifo_index();
    }

    /// Enqueues a batch in order after a live tunnel write fails.
    pub(crate) fn enqueue_batch(&mut self, target_hop_pk: [u8; 32], batch: Vec<SealedEnvelope>) {
        for env in batch {
            self.enqueue(target_hop_pk, env);
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn hop_len(&self, target_hop_pk: &[u8; 32]) -> usize {
        self.per_hop.get(target_hop_pk).map_or(0, VecDeque::len)
    }

    fn enqueue_in_memory(
        &mut self,
        target_hop_pk: [u8; 32],
        envelope: SealedEnvelope,
        compacted_other_hops: &mut Vec<[u8; 32]>,
    ) -> bool {
        let mut target_compacted = false;
        let before = self.total_frames;

        if !self.per_hop.contains_key(&target_hop_pk)
            && self.per_hop.len() >= MAX_TUNNEL_MAILBOXES
            && let Some(oldest_hop) = self.find_oldest_active_hop()
            && let Some(removed_queue) = self.per_hop.remove(&oldest_hop)
        {
            self.last_enqueue.remove(&oldest_hop);
            for (_, old_env) in removed_queue {
                self.total_bytes = self.total_bytes.saturating_sub(old_env.bucket_size());
                self.total_frames = self.total_frames.saturating_sub(1);
            }
            push_unique_hop(compacted_other_hops, oldest_hop);
        }

        if let Some(existing) = self.per_hop.get_mut(&target_hop_pk)
            && existing.len() >= MAX_TUNNEL_MAILBOX_FRAMES
            && let Some((_, dropped)) = existing.pop_front()
        {
            self.total_bytes = self.total_bytes.saturating_sub(dropped.bucket_size());
            self.total_frames = self.total_frames.saturating_sub(1);
            target_compacted = true;
        }

        let incoming_size = envelope.bucket_size();
        while self.total_bytes.saturating_add(incoming_size) > MAX_TUNNEL_MAILBOX_DISK_BYTES {
            let Some((seq, hop_pk)) = self.fifo_order.pop_front() else {
                break;
            };
            let mut became_empty = false;
            let mut evicted_one = false;
            if let Some(queue) = self.per_hop.get_mut(&hop_pk)
                && queue
                    .front()
                    .is_some_and(|(front_seq, _)| *front_seq == seq)
                && let Some((_, old_env)) = queue.pop_front()
            {
                self.total_bytes = self.total_bytes.saturating_sub(old_env.bucket_size());
                self.total_frames = self.total_frames.saturating_sub(1);
                became_empty = queue.is_empty();
                evicted_one = true;
            }
            if became_empty {
                self.per_hop.remove(&hop_pk);
                self.last_enqueue.remove(&hop_pk);
            }
            if evicted_one {
                if hop_pk == target_hop_pk {
                    target_compacted = true;
                } else {
                    push_unique_hop(compacted_other_hops, hop_pk);
                }
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.per_hop
            .entry(target_hop_pk)
            .or_default()
            .push_back((seq, envelope));
        self.fifo_order.push_back((seq, target_hop_pk));
        self.total_bytes = self.total_bytes.saturating_add(incoming_size);
        self.total_frames = self.total_frames.saturating_add(1);
        self.evictions = self
            .evictions
            .saturating_add((before + 1 - self.total_frames) as u64);
        self.maybe_compact_fifo_index();

        target_compacted
    }

    fn find_oldest_active_hop(&mut self) -> Option<[u8; 32]> {
        while let Some(&(seq, hop_pk)) = self.fifo_order.front() {
            let valid = self
                .per_hop
                .get(&hop_pk)
                .and_then(VecDeque::front)
                .is_some_and(|(front_seq, _)| *front_seq == seq);
            if valid {
                return Some(hop_pk);
            }
            self.fifo_order.pop_front();
        }
        self.per_hop.keys().next().copied()
    }

    fn maybe_compact_fifo_index(&mut self) {
        if self.fifo_order.len() <= self.total_frames.saturating_mul(2).saturating_add(64) {
            return;
        }
        let active_seqs: HashSet<(u64, [u8; 32])> = self
            .per_hop
            .iter()
            .flat_map(|(&hop_pk, q)| q.iter().map(move |&(seq, _)| (seq, hop_pk)))
            .collect();
        self.fifo_order.retain(|entry| active_seqs.contains(entry));
    }

    fn reload_from_dir(&mut self, dir: &Path) -> Result<()> {
        let entries = fs::read_dir(dir)
            .map_err(|_| OverlayError::Transport("mailbox directory read failed"))?;

        let mut candidates = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                continue;
            };
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if name_str.starts_with(TMP_FILE_PREFIX) {
                let _ = fs::remove_file(entry.path());
                continue;
            }
            let Some(hop_pk) = parse_hex_hop_filename(name_str) else {
                continue;
            };
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let modified = meta
                .modified()
                .unwrap_or_else(|_| SystemTime::now())
                .min(SystemTime::now());
            candidates.push((modified, name_str.to_string(), hop_pk, entry.path()));
        }

        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut loaded_hops: Vec<[u8; 32]> = Vec::with_capacity(candidates.len());
        let mut dummy_compacted = Vec::new();

        for (modified, _, hop_pk, path) in candidates {
            loaded_hops.push(hop_pk);
            for env in read_validated_envelopes(&path) {
                if modified.elapsed().is_ok_and(|age| age >= MAX_MAILBOX_IDLE) {
                    self.expirations = self.expirations.saturating_add(1);
                    continue;
                }
                let _ = self.enqueue_in_memory(hop_pk, env, &mut dummy_compacted);
            }
            if self.per_hop.contains_key(&hop_pk) {
                self.last_enqueue.insert(hop_pk, modified);
            }
        }

        for hop_pk in loaded_hops {
            self.compact(dir, &hop_pk);
        }

        Ok(())
    }
}

fn push_unique_hop(list: &mut Vec<[u8; 32]>, hop_pk: [u8; 32]) {
    if !list.contains(&hop_pk) {
        list.push(hop_pk);
    }
}

fn parse_hex_hop_filename(name: &str) -> Option<[u8; 32]> {
    if name.len() != 64 || !name.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex::decode(name).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

fn hop_file_path(dir: &Path, hop_pk: &[u8; 32]) -> PathBuf {
    dir.join(hex::encode(hop_pk))
}

fn hop_tmp_path(dir: &Path, hop_pk: &[u8; 32]) -> PathBuf {
    dir.join(format!("{TMP_FILE_PREFIX}{}", hex::encode(hop_pk)))
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder
            .create(dir)
            .map_err(|_| OverlayError::Transport("mailbox directory create failed"))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| OverlayError::Transport("mailbox directory chmod failed"))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
            .map_err(|_| OverlayError::Transport("mailbox directory create failed"))?;
    }
    Ok(())
}

fn open_private_append(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn open_private_truncate(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

fn append_hop_frame(dir: &Path, hop_pk: &[u8; 32], wire_bytes: &[u8]) {
    let path = hop_file_path(dir, hop_pk);
    if let Ok(mut file) = open_private_append(&path) {
        let _ = file.write_all(wire_bytes);
        let _ = file.flush();
    }
}

fn remove_hop_file(dir: &Path, hop_pk: &[u8; 32]) {
    let _ = fs::remove_file(hop_file_path(dir, hop_pk));
    let _ = fs::remove_file(hop_tmp_path(dir, hop_pk));
}

fn sync_hop_file(
    dir: &Path,
    hop_pk: &[u8; 32],
    queue_opt: Option<&VecDeque<(u64, SealedEnvelope)>>,
    last_enqueue: Option<SystemTime>,
) {
    let Some(queue) = queue_opt.filter(|q| !q.is_empty()) else {
        remove_hop_file(dir, hop_pk);
        return;
    };

    let tmp_path = hop_tmp_path(dir, hop_pk);
    let final_path = hop_file_path(dir, hop_pk);
    let write_ok = open_private_truncate(&tmp_path).and_then(|mut file| {
        for (_, env) in queue {
            file.write_all(env.as_wire_bytes())?;
        }
        if let Some(modified) = last_enqueue {
            file.set_modified(modified)?;
        }
        file.flush()
    });

    if write_ok.is_ok() {
        let _ = fs::rename(&tmp_path, &final_path);
    } else {
        let _ = fs::remove_file(&tmp_path);
    }
}

/// Reads concatenated `WBG0` `SealedEnvelope` frames from `path`, validating each frame
/// strictly via [`SealedEnvelope::from_wire_bytes`]. Stops cleanly if trailing bytes are
/// truncated or corrupted.
fn read_validated_envelopes(path: &Path) -> Vec<SealedEnvelope> {
    const MAX_SCAN_BYTES: usize = MAX_TUNNEL_MAILBOX_DISK_BYTES.saturating_mul(2);

    let Ok(file) = File::open(path) else {
        return Vec::new();
    };
    let mut reader = BufReader::new(file);
    let mut ring: VecDeque<SealedEnvelope> = VecDeque::with_capacity(MAX_TUNNEL_MAILBOX_FRAMES);
    let mut scanned_bytes: usize = 0;

    while scanned_bytes < MAX_SCAN_BYTES {
        let mut prefix = [0u8; 5];
        match reader.read(&mut prefix[0..1]) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if reader.read_exact(&mut prefix[1..5]).is_err() || prefix[0..4] != SUITE_TAG {
            break;
        }
        let bucket_idx = usize::from(prefix[4]);
        let Some(&frame_len) = ENVELOPE_BUCKETS.get(bucket_idx) else {
            break;
        };

        let mut wire = vec![0u8; frame_len];
        wire[0..5].copy_from_slice(&prefix);
        if reader.read_exact(&mut wire[5..]).is_err() {
            break;
        }
        scanned_bytes = scanned_bytes.saturating_add(frame_len);

        if let Ok(env) = SealedEnvelope::from_wire_bytes(wire) {
            if ring.len() >= MAX_TUNNEL_MAILBOX_FRAMES {
                ring.pop_front();
            }
            ring.push_back(env);
        } else {
            break;
        }
    }

    Vec::from(ring)
}
