//! Bounded worker for the core-owned synthetic store. No GUI or schema parsing.
use core_api::{
    candidate_restart::{Restored, Snapshot},
    candidate_store::{Commit, Store, StoreError},
};
use std::{
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError},
    thread::{self, JoinHandle},
};

/// Core-restored synthetic state, published once after opening the store.
pub struct Startup {
    /// Restored state remains locked; the UI must explicitly unlock it.
    pub restored: Option<Restored>,
    snapshot: Option<Snapshot>,
    /// An interrupted staging file was discarded by the core store.
    pub recovered: bool,
    /// The core migrated an older supported synthetic snapshot.
    pub migrated: bool,
}

enum Event {
    Ready(Startup),
    Saved(Commit),
    Stopped,
    Failed(StoreError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Health {
    Healthy,
    Refused,
    Uncertain,
}

/// One in-flight write and one latest pending snapshot, polled by a UI loop.
/// Call `finish` and keep polling until `terminal` before normal shutdown.
pub struct Worker {
    commands: Option<SyncSender<Option<Snapshot>>>,
    events: Receiver<Event>,
    thread: Option<JoinHandle<()>>,
    ready: bool,
    active: bool,
    submitted: Option<Snapshot>,
    pending: Option<Snapshot>,
    saved: Option<Snapshot>,
    closing: bool,
    health: Health,
    initial_label: &'static str,
}

fn run(
    path: &Path,
    commands: &Receiver<Option<Snapshot>>,
    events: &SyncSender<Event>,
) -> Result<(), StoreError> {
    let mut store = Store::open_with_parents(path)?;
    let restored = store.load()?;
    let snapshot = restored
        .as_ref()
        .map(|r| {
            let negotiated = r
                .core
                .negotiate(core_api::CLIENT_CORE_API_VERSION)
                .map_err(|e| StoreError::Snapshot(e.into()))?;
            r.core
                .synthetic_restart_snapshot(negotiated, r.profile.handle)
                .map_err(StoreError::Snapshot)
        })
        .transpose()?;
    let migrated = restored.as_ref().is_some_and(|r| r.migrated);
    if migrated
        && let Some(snapshot) = &snapshot
        && store.save(snapshot)? != Commit::Durable
    {
        let _ = events.send(Event::Saved(Commit::PublishedUncertain));
        return Ok(());
    }
    if events
        .send(Event::Ready(Startup {
            restored,
            snapshot,
            recovered: store.recovered_staging(),
            migrated,
        }))
        .is_err()
    {
        return Ok(());
    }
    while let Ok(command) = commands.recv() {
        let Some(snapshot) = command else {
            // Drop the directory lock before reporting terminal completion.
            drop(store);
            let _ = events.send(Event::Stopped);
            return Ok(());
        };
        let committed = store.save(&snapshot)?;
        if events.send(Event::Saved(committed)).is_err() || committed != Commit::Durable {
            return Ok(());
        }
    }
    Ok(())
}

impl Worker {
    /// Start opening a task-owned synthetic store on a dedicated worker thread.
    ///
    /// # Errors
    /// Returns a thread creation error. Store failures arrive through `poll`
    /// and `healthy`; no failed or corrupt store is silently reset.
    pub fn start(path: PathBuf) -> std::io::Result<Self> {
        let (commands, receiver) = mpsc::sync_channel(1);
        let (sender, events) = mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("synthetic-store".into())
            .spawn(move || {
                if let Err(error) = run(&path, &receiver, &sender) {
                    let _ = sender.send(Event::Failed(error));
                }
            })?;
        Ok(Self {
            commands: Some(commands),
            events,
            thread: Some(thread),
            ready: false,
            active: true,
            submitted: None,
            pending: None,
            saved: None,
            closing: false,
            health: Health::Healthy,
            initial_label: "Opening synthetic local store…",
        })
    }

    /// Replace the pending snapshot; reject later work after closing or refusal.
    pub fn queue(&mut self, snapshot: Option<Snapshot>) {
        if self.closing || !self.healthy() {
            return;
        }
        // One latest snapshot; never an unbounded command/event backlog.
        self.pending =
            snapshot.filter(|s| self.submitted.as_ref().or(self.saved.as_ref()) != Some(s));
    }

    /// Request bounded-queue drainage and release of the store lock.
    pub fn finish(&mut self) {
        self.closing = true;
    }

    /// Stop accepting writes after an invalid snapshot or caller failure.
    pub fn refuse(&mut self) {
        self.health = Health::Refused;
        self.pending = None;
        self.commands.take();
    }

    /// Whether the worker has exited and been joined after consuming its result.
    #[must_use]
    pub fn terminal(&self) -> bool {
        self.thread.is_none()
    }

    /// Whether writes remain admitted without refusal or uncertain durability.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.health == Health::Healthy
    }

    /// Fixed display category; never exposes paths or operating-system errors.
    #[must_use]
    pub fn label(&self) -> &'static str {
        if self.health == Health::Uncertain {
            "Synthetic state was published; durability is uncertain. Close and reopen to inspect it."
        } else if self.health == Health::Refused {
            "Synthetic storage refused. Changes may not be saved. Existing data was not reset; close and inspect the store."
        } else if self.closing {
            "Finishing synthetic state save before closing…"
        } else if !self.ready {
            "Opening synthetic local store…"
        } else if self.active || self.pending.is_some() {
            "Saving synthetic state…"
        } else {
            self.initial_label
        }
    }

    /// Consume at most one completion and submit at most one queued operation.
    pub fn poll(&mut self) -> Option<Startup> {
        let mut startup = None;
        // At most one operation is in flight; bound work even on disconnect.
        match self.events.try_recv() {
            Ok(Event::Ready(boot)) => {
                self.ready = true;
                self.active = false;
                self.saved.clone_from(&boot.snapshot);
                self.initial_label = match (boot.recovered, boot.migrated) {
                    (true, true) => {
                        "Interrupted staging discarded; synthetic store migrated and restored locked."
                    }
                    (true, false) => {
                        "Interrupted staging discarded; committed synthetic state restored locked."
                    }
                    (false, true) => "Synthetic store migrated and restored locked.",
                    (false, false) => "Synthetic state saved locally. No encryption or network.",
                };
                if boot.restored.is_none() {
                    self.initial_label = if boot.recovered {
                        "Interrupted initial save discarded. No committed synthetic profile exists."
                    } else {
                        "New synthetic store. No profile saved yet."
                    };
                }
                startup = Some(boot);
            }
            Ok(Event::Saved(Commit::Durable)) => {
                self.saved = self.submitted.take();
                self.active = false;
                self.initial_label = "Synthetic state saved locally. No encryption or network.";
            }
            Ok(Event::Saved(Commit::PublishedUncertain)) => {
                self.health = Health::Uncertain;
                self.active = false;
            }
            Ok(Event::Stopped) => self.active = false,
            Ok(Event::Failed(error)) => {
                // Consume only the closed category; never display path/OS details.
                let _ = error;
                self.health = Health::Refused;
                self.active = false;
            }
            Err(TryRecvError::Disconnected) => {
                self.active = false;
                if !self.closing && self.healthy() {
                    self.health = Health::Refused;
                }
            }
            Err(TryRecvError::Empty) => (),
        }
        if !self.healthy() {
            self.commands.take();
            self.pending = None;
        }
        if self.ready
            && !self.active
            && self.healthy()
            && let Some(sender) = &self.commands
        {
            if let Some(snapshot) = self.pending.take() {
                if self.saved.as_ref() != Some(&snapshot) {
                    if sender.try_send(Some(snapshot.clone())).is_ok() {
                        self.submitted = Some(snapshot);
                        self.active = true;
                    } else {
                        self.health = Health::Refused;
                        self.commands.take();
                    }
                }
            } else if self.closing {
                if sender.try_send(None).is_ok() {
                    self.active = true;
                } else {
                    self.health = Health::Refused;
                }
                self.commands.take();
            }
        }
        // A thread may exit after our empty try_recv but before this check.
        // Do not declare terminal until its queued completion was consumed.
        if !self.active
            && self.thread.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            self.health = Health::Refused;
        }
        startup
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.commands.take();
    }
}

#[cfg(test)]
#[path = "persistence_tests.rs"]
mod tests;
