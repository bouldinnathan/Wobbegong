//! Disk-backed and in-memory bounded FIFO `SealedEnvelope` tunnel mailbox store.
//!
//! When `mailbox_dir` is configured on a relay node (`relay_enabled == true`),
//! only canonical `WBG0` `SealedEnvelope` wire frames (`envelope.as_wire_bytes()`)
//! are persisted per `target_hop_pk` (`hex::encode(target_hop_pk)`) with `0700`
//! directory and `0600` file permissions on Unix. Zero plaintext touches disk,
//! and every reloaded frame is re-validated via [`SealedEnvelope::from_wire_bytes`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::envelope::{ENVELOPE_BUCKETS, SUITE_TAG, SealedEnvelope};
use crate::error::{OverlayError, Result};

/// Maximum queued `SealedEnvelope` frames buffered per target `hop_pk` on a blind relay.
pub const MAX_TUNNEL_MAILBOX_FRAMES: usize = 512;

/// Cap a non-consuming copy below the largest sealed reply bucket, including
/// room for the control message. The router still owns the original queue.
pub const MAX_MAILBOX_COPY_BYTES: usize = 120 * 1024;
/// Frame limit shared by the router, decoder and linked phone's saved copy.
pub const MAX_MAILBOX_COPY_FRAMES: usize = 32;

/// Parse a bounded concatenation of canonical, still-sealed mailbox frames.
/// No content, routing instruction or message is opened by this operation.
///
/// # Errors
/// Rejects oversized, malformed or partial batches in their entirety.
pub fn mailbox_copy_frames(mut bytes: &[u8]) -> Result<Vec<SealedEnvelope>> {
    if bytes.len() > MAX_MAILBOX_COPY_BYTES {
        return Err(OverlayError::InvalidBucketLength(bytes.len()));
    }
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let size = bytes
            .get(SUITE_TAG.len())
            .and_then(|code| ENVELOPE_BUCKETS.get(usize::from(*code)))
            .copied()
            .ok_or(OverlayError::InvalidBucketLength(bytes.len()))?;
        if size > bytes.len() || out.len() == MAX_MAILBOX_COPY_FRAMES {
            return Err(OverlayError::InvalidBucketLength(bytes.len()));
        }
        out.push(SealedEnvelope::from_wire_bytes(bytes[..size].to_vec())?);
        bytes = &bytes[size..];
    }
    Ok(out)
}

/// Maximum total bytes across all persisted/queued relay tunnel mailboxes (`64 MiB`).
pub const MAX_TUNNEL_MAILBOX_DISK_BYTES: usize = 64 * 1024 * 1024;

/// Maximum distinct `hop_pk` mailboxes retained simultaneously on a blind relay.
pub const MAX_TUNNEL_MAILBOXES: usize = 1024;

const MAX_SCAN_BYTES: usize = MAX_TUNNEL_MAILBOX_DISK_BYTES.saturating_mul(2);
const TMP_FILE_PREFIX: &str = ".tmp.";
// Keep the original opaque wire format. A queue expires after 30 idle days.
const MAX_MAILBOX_IDLE: Duration = Duration::from_secs(30 * 24 * 3600);

fn idle_expired(last_enqueue: SystemTime, now: SystemTime) -> bool {
    now.duration_since(last_enqueue)
        .is_ok_and(|age| age >= MAX_MAILBOX_IDLE)
}

// Keep every queue operation on the directory that was actually opened.
// A path check alone would still allow a mount change before rename or unlink.
struct MailboxDirectory {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    binding: DirectoryBinding,
}

#[cfg(target_os = "linux")]
struct DirectoryBinding {
    configured: PathBuf,
    handle: File,
    identity: (u64, u64),
    detached: std::sync::atomic::AtomicBool,
}

impl MailboxDirectory {
    fn open(path: PathBuf) -> Result<Self> {
        ensure_private_dir(&path)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
            let error = || OverlayError::Transport("cannot pin mailbox directory");
            let handle = File::open(&path).map_err(|_| error())?;
            let meta = handle.metadata().map_err(|_| error())?;
            let pinned = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
            let via_proc = fs::metadata(&pinned).map_err(|_| error())?;
            let identity = (meta.dev(), meta.ino());
            if !meta.is_dir() || (via_proc.dev(), via_proc.ino()) != identity {
                return Err(error());
            }
            let directory = Self {
                path: pinned,
                binding: DirectoryBinding {
                    configured: path,
                    handle,
                    identity,
                    detached: false.into(),
                },
            };
            if directory.current().is_none() {
                return Err(error());
            }
            Ok(directory)
        }
        #[cfg(not(target_os = "linux"))]
        Ok(Self { path })
    }

    fn attached(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            use std::sync::atomic::Ordering;
            let binding = &self.binding;
            !binding.detached.load(Ordering::Relaxed)
                && fs::symlink_metadata(&binding.configured)
                    .is_ok_and(|m| m.is_dir() && (m.dev(), m.ino()) == binding.identity)
        }
        #[cfg(not(target_os = "linux"))]
        {
            fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_dir())
        }
    }

    fn current(&self) -> Option<&Path> {
        #[cfg(target_os = "linux")]
        if !self.attached() {
            // RAM can advance while disk writes are suspended. Never
            // append to a stale prefix if the old mount later reappears.
            self.binding
                .detached
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return None;
        }
        Some(&self.path)
    }

    fn sync_current(&self) -> bool {
        #[cfg(target_os = "linux")]
        let result = self.binding.handle.sync_all();
        #[cfg(not(target_os = "linux"))]
        let result = File::open(&self.path).and_then(|file| file.sync_all());
        result.is_ok() && self.current().is_some()
    }
}

pub(crate) struct TunnelMailboxStore {
    mailbox_dir: Option<MailboxDirectory>,
    per_hop: HashMap<[u8; 32], VecDeque<(u64, SealedEnvelope)>>,
    fifo_order: VecDeque<(u64, [u8; 32])>,
    next_seq: u64,
    total_bytes: usize,
    total_frames: usize,
    last_enqueue: HashMap<[u8; 32], SystemTime>,
    last_sweep: Option<SystemTime>,
    evictions: u64,
    expirations: u64,
    pub(crate) incomplete_queues_at_startup: usize,
}

impl TunnelMailboxStore {
    /// Opens a tunnel mailbox store, reloading and validating persisted `SealedEnvelope`
    /// frames from `mailbox_dir` when `relay_enabled` is `true`.
    pub(crate) fn open(mailbox_dir: Option<PathBuf>, relay_enabled: bool) -> Result<Self> {
        let active_dir = mailbox_dir
            .filter(|_| relay_enabled)
            .map(MailboxDirectory::open)
            .transpose()?;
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
            incomplete_queues_at_startup: 0,
        };

        if let Some(dir) = store.mailbox_dir.as_ref().map(|d| d.path.clone()) {
            store.reload_from_dir(&dir)?;
            if store.directory_detached() {
                return Err(OverlayError::Transport(
                    "mailbox directory changed during startup",
                ));
            }
        }

        Ok(store)
    }

    pub(crate) fn disk_backed(&self) -> bool {
        self.mailbox_dir.is_some()
    }

    pub(crate) fn directory_detached(&self) -> bool {
        self.mailbox_dir
            .as_ref()
            .is_some_and(|dir| dir.current().is_none())
    }

    /// Enqueues a `SealedEnvelope` for `target_hop_pk`, enforcing per-hop (`512` frames),
    /// hop-count (`1024`), and global `64 MiB` FIFO eviction limits. Ordinary
    /// writes and recovery batches do not request a durable storage receipt.
    pub(crate) fn enqueue(&mut self, target_hop_pk: [u8; 32], envelope: SealedEnvelope) {
        self.enqueue_frame(target_hop_pk, envelope, false);
    }

    /// Returns true only after the exact newly queued frame is in a synced,
    /// reloadable FIFO. A failed persistence attempt leaves it available in RAM.
    #[must_use]
    pub(crate) fn enqueue_with_receipt(
        &mut self,
        target_hop_pk: [u8; 32],
        env: SealedEnvelope,
    ) -> bool {
        self.enqueue_frame(target_hop_pk, env, true)
    }

    fn enqueue_frame(
        &mut self,
        target_hop_pk: [u8; 32],
        envelope: SealedEnvelope,
        durable: bool,
    ) -> bool {
        let now = SystemTime::now();
        self.expire_if_idle(&target_hop_pk, now);
        let sequence = self.next_seq;
        let mut compacted_other_hops: Vec<[u8; 32]> = Vec::new();
        let target_compacted =
            self.enqueue_in_memory(target_hop_pk, envelope, &mut compacted_other_hops);
        self.last_enqueue.insert(target_hop_pk, now);

        let Some(directory) = &self.mailbox_dir else {
            return false;
        };
        let Some(dir) = directory.current() else {
            return false;
        };
        let mut persisted = true;
        for other_hop in compacted_other_hops {
            persisted &= self.compact(dir, &other_hop, durable).is_ok();
        }
        let Some(queue) = self.per_hop.get(&target_hop_pk) else {
            return false;
        };
        if queue.back().is_none_or(|(seq, _)| *seq != sequence) {
            return false;
        }
        // Append to a complete prefix. Rebuild after eviction or a torn
        // write so the loader can reach the new frame after a restart.
        if target_compacted
            || queue.len() == 1
            || append_hop_frame(dir, &target_hop_pk, queue, durable).is_err()
        {
            persisted &= self.compact(dir, &target_hop_pk, durable).is_ok();
        }
        durable && persisted && directory.sync_current()
    }

    /// Whether unexpired opaque frames are waiting right now. This neither
    /// acknowledges delivery nor asserts that a queued frame is durable.
    /// A detached store is unknown. Incomplete startup queues make negative
    /// answers unreliable because only an aggregate damage count is retained.
    /// Never latch detachment, sweep, change counters or refresh idle time.
    pub(crate) fn activity_waiting(&self, target: &[u8; 32]) -> Option<bool> {
        if self.mailbox_dir.as_ref().is_some_and(|dir| !dir.attached()) {
            return None;
        }
        if self
            .per_hop
            .get(target)
            .is_some_and(|queue| !queue.is_empty())
            && !idle_expired(*self.last_enqueue.get(target)?, SystemTime::now())
        {
            return Some(true);
        }
        (self.incomplete_queues_at_startup == 0).then_some(false)
    }

    /// Preserve the exact prefix and leave expiry, receipts and capacity alone.
    /// A too-large first envelope still produces a positive activity result.
    pub(crate) fn sealed_copy(&self, target: &[u8; 32]) -> Option<(bool, Vec<u8>)> {
        let waiting = self.activity_waiting(target)?;
        let mut bytes = Vec::new();
        if waiting {
            let queue = self.per_hop.get(target)?;
            for (_, envelope) in queue.iter().take(MAX_MAILBOX_COPY_FRAMES) {
                let frame = envelope.as_wire_bytes();
                if bytes.len() + frame.len() > MAX_MAILBOX_COPY_BYTES {
                    break;
                }
                bytes.extend_from_slice(frame);
            }
        }
        Some((waiting, bytes))
    }

    /// Captures the upper boundary of the currently queued batch.
    pub(crate) fn batch_end(&mut self, target: &[u8; 32]) -> Option<u64> {
        self.expire_if_idle(target, SystemTime::now());
        self.per_hop.get(target)?.back().map(|(seq, _)| *seq)
    }

    fn compact(&self, dir: &Path, hop: &[u8; 32], durable: bool) -> io::Result<()> {
        sync_hop_file(
            dir,
            hop,
            self.per_hop.get(hop),
            self.last_enqueue.get(hop).copied(),
            durable,
        )
    }

    fn expire_if_idle(&mut self, hop: &[u8; 32], now: SystemTime) {
        if self
            .last_enqueue
            .get(hop)
            .is_some_and(|time| idle_expired(*time, now))
        {
            if let Some(queue) = self.per_hop.remove(hop) {
                self.expirations = self.expirations.saturating_add(queue.len() as u64);
                self.total_frames -= queue.len();
                self.total_bytes -= queue
                    .iter()
                    .map(|(_, env)| env.bucket_size())
                    .sum::<usize>();
            }
            self.last_enqueue.remove(hop);
            if let Some(dir) = self
                .mailbox_dir
                .as_ref()
                .and_then(MailboxDirectory::current)
            {
                let _ = remove_hop_file(dir, hop);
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

    /// Removes a prefix while preserving later arrivals. Return only the
    /// frames still present, since capacity eviction can race with a receipt.
    pub(crate) fn acknowledge_through(&mut self, target: &[u8; 32], end: u64) -> u64 {
        let Some(queue) = self.per_hop.get_mut(target) else {
            return 0;
        };
        if queue.front().is_none_or(|(seq, _)| *seq > end) {
            return 0;
        }
        let mut removed = 0;
        while queue.front().is_some_and(|(seq, _)| *seq <= end) {
            let (_, env) = queue.pop_front().expect("queued mailbox frame");
            self.total_bytes = self.total_bytes.saturating_sub(env.bucket_size());
            self.total_frames = self.total_frames.saturating_sub(1);
            removed += 1;
        }
        if queue.is_empty() {
            self.per_hop.remove(target);
            self.last_enqueue.remove(target);
        }
        if let Some(dir) = self
            .mailbox_dir
            .as_ref()
            .and_then(MailboxDirectory::current)
        {
            let _ = self.compact(dir, target, false);
        }
        self.maybe_compact_fifo_index();
        removed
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
            candidates.push((
                modified,
                name_str.to_string(),
                hop_pk,
                entry.path(),
                meta.len(),
            ));
        }

        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut loaded_hops: Vec<[u8; 32]> = Vec::with_capacity(candidates.len());
        let mut dummy_compacted = Vec::new();

        for (modified, _, hop_pk, path, file_bytes) in candidates {
            loaded_hops.push(hop_pk);
            let (frames, validated_bytes) = read_validated_envelopes(&path)
                .map_err(|_| OverlayError::Transport("mailbox file read failed"))?;
            // Count each incomplete file once, before compaction. Fully parsed
            // frames still count as validated if they later expire or are evicted.
            if frames.is_empty() || validated_bytes != file_bytes {
                self.incomplete_queues_at_startup += 1;
            }
            for env in frames {
                if idle_expired(modified, SystemTime::now()) {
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
            let _ = self.compact(dir, &hop_pk, false);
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
        if !fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
            return Err(OverlayError::Transport("invalid mailbox directory"));
        }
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
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let file = OpenOptions::new().append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn create_private_temp(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn checked_wire_bytes(env: &SealedEnvelope) -> io::Result<&[u8]> {
    let wire = env.as_wire_bytes();
    if !wire.starts_with(&SUITE_TAG)
        || wire
            .get(4)
            .and_then(|code| ENVELOPE_BUCKETS.get(usize::from(*code)))
            != Some(&wire.len())
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(wire)
}

fn append_hop_frame(
    dir: &Path,
    hop_pk: &[u8; 32],
    queue: &VecDeque<(u64, SealedEnvelope)>,
    durable: bool,
) -> io::Result<()> {
    let path = hop_file_path(dir, hop_pk);
    let mut file = open_private_append(&path)?;
    let mut frames = queue.iter();
    let (_, latest) = frames.next_back().ok_or(io::ErrorKind::InvalidData)?;
    let prefix: u64 = frames.map(|(_, env)| env.bucket_size() as u64).sum();
    if file.metadata()?.len() != prefix {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Check, append and sync on the same open file. A failed append will
    // fall back to atomic replacement from the bounded in-memory queue.
    let result = (|| {
        file.write_all(checked_wire_bytes(latest)?)?;
        file.flush()?;
        if durable {
            file.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        // Avoid leaving an incomplete suffix even if the replacement fails.
        let _ = file.set_len(prefix);
    }
    result
}

fn remove_hop_file(dir: &Path, hop_pk: &[u8; 32]) -> io::Result<()> {
    match fs::remove_file(hop_file_path(dir, hop_pk)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn sync_hop_file(
    dir: &Path,
    hop_pk: &[u8; 32],
    queue_opt: Option<&VecDeque<(u64, SealedEnvelope)>>,
    last_enqueue: Option<SystemTime>,
    durable: bool,
) -> io::Result<()> {
    let Some(queue) = queue_opt.filter(|q| !q.is_empty()) else {
        return remove_hop_file(dir, hop_pk);
    };

    let tmp_path = hop_tmp_path(dir, hop_pk);
    let final_path = hop_file_path(dir, hop_pk);
    let mut file = create_private_temp(&tmp_path)?;
    let result = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // A restrictive umask can remove even the owner's read bit.
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        for (_, env) in queue {
            file.write_all(checked_wire_bytes(env)?)?;
        }
        if let Some(modified) = last_enqueue {
            file.set_modified(modified)?;
        }
        file.flush()?;
        if durable {
            file.sync_all()?;
        }
        drop(file);
        fs::rename(&tmp_path, &final_path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn read_complete(reader: &mut impl Read, bytes: &mut [u8]) -> io::Result<bool> {
    match reader.read_exact(bytes) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

/// Reads concatenated `WBG0` `SealedEnvelope` frames from `path`, validating each frame
/// strictly via [`SealedEnvelope::from_wire_bytes`]. Stops cleanly if trailing bytes are
/// truncated or corrupted. Also returns the size of the entire valid prefix,
/// including any frames displaced from the bounded ring.
fn read_validated_envelopes(path: &Path) -> io::Result<(Vec<SealedEnvelope>, u64)> {
    let mut ring: VecDeque<SealedEnvelope> = VecDeque::with_capacity(MAX_TUNNEL_MAILBOX_FRAMES);
    let valid_bytes = scan_validated_envelopes(File::open(path)?, |env| {
        if ring.len() >= MAX_TUNNEL_MAILBOX_FRAMES {
            ring.pop_front();
        }
        ring.push_back(env);
    })?;
    Ok((Vec::from(ring), valid_bytes))
}

fn scan_validated_envelopes(
    input: impl Read,
    mut visit: impl FnMut(SealedEnvelope),
) -> io::Result<u64> {
    let mut reader = BufReader::new(input);
    let mut scanned_bytes: usize = 0;

    while scanned_bytes < MAX_SCAN_BYTES {
        let mut prefix = [0u8; 5];
        if !read_complete(&mut reader, &mut prefix)? || prefix[0..4] != SUITE_TAG {
            break;
        }
        let bucket_idx = usize::from(prefix[4]);
        let Some(&frame_len) = ENVELOPE_BUCKETS.get(bucket_idx) else {
            break;
        };

        let mut wire = vec![0u8; frame_len];
        wire[0..5].copy_from_slice(&prefix);
        if !read_complete(&mut reader, &mut wire[5..])? {
            break;
        }
        if let Ok(env) = SealedEnvelope::from_wire_bytes(wire) {
            scanned_bytes = scanned_bytes.saturating_add(frame_len);
            visit(env);
        } else {
            break;
        }
    }

    Ok(scanned_bytes as u64)
}

/// Framing and retention facts for a single stopped router queue.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxQueueInspection {
    /// All complete frames in the valid prefix, including any past the ring limit.
    pub frames: usize,
    /// Length of the valid prefix in bytes.
    pub valid_bytes: u64,
    /// The last write is old enough for the idle expiry policy to apply.
    pub expired: bool,
    /// Startup would retain only the most recent frames in the valid prefix.
    pub over_capacity: bool,
    /// An empty queue file, a damaged suffix or the scan limit needs review.
    pub incomplete: bool,
}

/// Inspect an already opened regular file without replaying, repairing or expiring it.
/// The caller must keep the router stopped and check the file's origin. This checks
/// opaque framing only, without authenticating the contents or confirming delivery.
#[cfg(target_os = "linux")]
pub fn inspect_mailbox_queue(
    mut file: File,
    now: SystemTime,
) -> io::Result<MailboxQueueInspection> {
    use std::io::Seek;

    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let modified = metadata.modified()?;
    file.rewind()?;
    let mut frames = 0;
    let input = (&file).take(metadata.len().min(MAX_SCAN_BYTES as u64));
    let valid_bytes = scan_validated_envelopes(input, |_| frames += 1)?;
    let after = file.metadata()?;
    if after.len() != metadata.len() || after.modified()? != modified {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(MailboxQueueInspection {
        frames,
        valid_bytes,
        expired: idle_expired(modified, now),
        over_capacity: frames > MAX_TUNNEL_MAILBOX_FRAMES,
        // Normal compaction unlinks an empty queue. A zero-length file can
        // be the only trace left after a truncated backup.
        incomplete: frames == 0 || valid_bytes != metadata.len(),
    })
}

#[cfg(target_os = "linux")]
#[test]
fn stopped_mailbox_scan_preserves_torn_queue_and_counts_valid_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("queue");
    let target = crate::HopKeyPair::generate().unwrap().public_key();
    let frame = SealedEnvelope::seal_to_x25519(&target, &[1]).unwrap();
    let mut bytes = frame.as_wire_bytes().repeat(MAX_TUNNEL_MAILBOX_FRAMES);
    fs::write(&path, &bytes).unwrap();
    let inspect = |now| inspect_mailbox_queue(File::open(&path).unwrap(), now).unwrap();
    let full = inspect(SystemTime::now());
    assert_eq!(full.frames, MAX_TUNNEL_MAILBOX_FRAMES);
    assert!(!full.over_capacity && !full.incomplete);

    bytes.extend_from_slice(frame.as_wire_bytes());
    let valid_bytes = bytes.len() as u64;
    bytes.extend_from_slice(&frame.as_wire_bytes()[..6]);
    fs::write(&path, &bytes).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let torn = MailboxQueueInspection {
        frames: MAX_TUNNEL_MAILBOX_FRAMES + 1,
        valid_bytes,
        expired: false,
        over_capacity: true,
        incomplete: true,
    };
    assert_eq!(inspect(modified), torn);
    assert_eq!(inspect(modified), torn);
    assert_eq!(
        inspect(modified + MAX_MAILBOX_IDLE),
        MailboxQueueInspection {
            expired: true,
            ..torn
        }
    );
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    fs::write(&path, []).unwrap();
    assert!(inspect(modified).incomplete);
}

#[test]
fn mailbox_activity_never_collects_or_refreshes_queued_frames() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mailboxes");
    let target = crate::HopKeyPair::generate().unwrap().public_key();
    let frame = SealedEnvelope::seal_to_x25519(&target, &[1]).unwrap();
    let file = hop_file_path(&path, &target);
    let open = || TunnelMailboxStore::open(Some(path.clone()), true).unwrap();
    let mut store = open();
    assert_eq!(store.activity_waiting(&target), Some(false));
    store.enqueue(target, frame.clone());
    let enqueued = store.last_enqueue[&target];
    let parked = dir.path().join("parked");
    fs::rename(&path, &parked).unwrap();
    assert_eq!(store.activity_waiting(&target), None);
    fs::rename(parked, &path).unwrap();
    for _ in 0..2 {
        assert_eq!(store.activity_waiting(&target), Some(true));
    }
    assert_eq!(store.last_enqueue[&target], enqueued);
    let expired = enqueued - MAX_MAILBOX_IDLE - Duration::from_secs(1);
    store.last_enqueue.insert(target, expired);
    for _ in 0..2 {
        assert_eq!(store.activity_waiting(&target), Some(false));
    }
    assert_eq!(store.last_enqueue[&target], expired);
    assert_eq!(store.total_frames, 1);
    assert_eq!(store.total_bytes, frame.bucket_size());
    assert_eq!((store.evictions, store.expirations), (0, 0));
    assert_eq!(fs::read(&file).unwrap(), frame.as_wire_bytes());
    drop(store);

    // A truncated suffix leaves a usable frame, but absence is uncertain.
    open_private_append(&file)
        .unwrap()
        .write_all(b"WBG")
        .unwrap();
    let mut recovered = open();
    assert_eq!(recovered.activity_waiting(&target), Some(true));
    assert_eq!(recovered.acknowledge_through(&target, u64::MAX), 1);
    assert_eq!(recovered.activity_waiting(&target), None);
    drop(recovered);

    // An empty queue file can be the only evidence of a truncated restore.
    fs::write(&file, []).unwrap();
    let recovered = open();
    assert_eq!(recovered.incomplete_queues_at_startup, 1);
    assert_eq!(recovered.activity_waiting(&target), None);
}

#[test]
#[cfg(target_os = "linux")]
fn mailbox_swap_stops_disk_mutations_and_receipts_until_restart() {
    use std::os::unix::fs::symlink;

    let base = tempfile::tempdir().unwrap();
    let path = base.path().join("mailboxes");
    let parked = base.path().join("original");
    let target = crate::HopKeyPair::generate().unwrap().public_key();
    let frame = |id| SealedEnvelope::seal_to_x25519(&target, &[id]).unwrap();
    let first = frame(1);
    let other = frame(2);
    let open = || TunnelMailboxStore::open(Some(path.clone()), true).unwrap();
    let mut store = open();
    assert!(store.enqueue_with_receipt(target, first.clone()));
    assert!(!store.directory_detached());
    fs::rename(&path, &parked).unwrap();
    fs::create_dir(&path).unwrap();
    let replacement = hop_file_path(&path, &target);
    fs::write(&replacement, other.as_wire_bytes()).unwrap();
    // The replacement even has the expected prefix length. Never append
    // to it, rewrite it after collection, or delete it on expiry.
    assert!(!store.enqueue_with_receipt(target, frame(3)));
    assert!(store.directory_detached());
    assert_eq!(store.hop_len(&target), 2);
    assert_eq!(store.acknowledge_through(&target, 1), 1);
    assert_eq!(fs::read(&replacement).unwrap(), other.as_wire_bytes());
    store.maintenance(SystemTime::now() + MAX_MAILBOX_IDLE + Duration::from_secs(1));
    assert_eq!(store.hop_len(&target), 0);
    assert_eq!(fs::read(&replacement).unwrap(), other.as_wire_bytes());
    fs::rename(&path, base.path().join("replacement")).unwrap();
    symlink(&parked, &path).unwrap();
    assert!(TunnelMailboxStore::open(Some(path.clone()), true).is_err());
    fs::remove_file(&path).unwrap();
    fs::rename(&parked, &path).unwrap();
    assert!(!store.enqueue_with_receipt(target, frame(4)));
    assert_eq!(fs::read(&replacement).unwrap(), first.as_wire_bytes());
    drop(store);
    let mut restarted = open();
    assert!(!restarted.directory_detached());
    assert_eq!(restarted.hop_len(&target), 1);
    assert!(restarted.enqueue_with_receipt(target, frame(5)));
}

#[test]
fn storage_receipt_requires_a_reloadable_fifo() {
    let target = crate::HopKeyPair::generate().unwrap().public_key();
    let frames = [1, 2, 3, 4].map(|id| SealedEnvelope::seal_to_x25519(&target, &[id]).unwrap());
    let mut memory = TunnelMailboxStore::open(None, true).unwrap();
    assert!(!memory.enqueue_with_receipt(target, frames[0].clone()));
    assert_eq!(memory.hop_len(&target), 1);

    let dir = tempfile::tempdir().unwrap();
    let open = || TunnelMailboxStore::open(Some(dir.path().to_owned()), true).unwrap();
    let mut store = open();
    let path = hop_file_path(dir.path(), &target);
    let temporary = hop_tmp_path(dir.path(), &target);
    assert!(store.enqueue_with_receipt(target, frames[0].clone()));
    // A directory at the staging path blocks replacement even as root.
    // A healthy append needs no replacement.
    fs::create_dir(&temporary).unwrap();
    assert!(store.enqueue_with_receipt(target, frames[1].clone()));
    // An interrupted append would hide any later frames from the loader.
    open_private_append(&path)
        .unwrap()
        .write_all(b"WBG")
        .unwrap();
    let before = fs::read(&path).unwrap();
    assert!(!store.enqueue_with_receipt(target, frames[2].clone()));
    assert_eq!(fs::read(&path).unwrap(), before);
    fs::remove_dir(temporary).unwrap();
    assert!(store.enqueue_with_receipt(target, frames[3].clone()));
    drop(store);
    let reloaded = open();
    let window = reloaded.batch_window(&target, 0, u64::MAX, 4);
    assert_eq!(window.len(), frames.len());
    for ((_, stored), expected) in window.iter().zip(&frames) {
        assert_eq!(stored.as_wire_bytes(), expected.as_wire_bytes());
    }
}
