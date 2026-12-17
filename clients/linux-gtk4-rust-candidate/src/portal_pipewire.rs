//! Selected-node liveness on the portal-granted connection only.
use crate::portal_transport::Failure;
use pipewire::{context::ContextRc, core::CoreRc, loop_::LoopRc, registry::RegistryRc};
use std::{cell::Cell, os::fd::OwnedFd, rc::Rc};

const MAX_GLOBALS: u32 = 128;

#[derive(Default)]
struct State {
    seen: Cell<bool>,
    barrier: Cell<bool>,
    revoked: Cell<bool>,
    globals: Cell<u32>,
}

impl State {
    fn global(&self, selected: bool, readable_node: bool) {
        let count = self.globals.get().saturating_add(1);
        self.globals.set(count);
        if count > MAX_GLOBALS || (selected && (!readable_node || self.seen.replace(true))) {
            self.revoked.set(true);
        }
    }

    fn removed(&self, selected: bool) {
        if selected {
            self.revoked.set(true);
        }
    }

    fn ready(&self) -> Result<bool, Failure> {
        if self.revoked.get() || (self.barrier.get() && !self.seen.get()) {
            self.revoked.set(true);
            Err(Failure::Revoked)
        } else {
            Ok(self.barrier.get() && self.seen.get())
        }
    }
}

pub(crate) struct Monitor {
    // Listeners must detach before the objects to which their hooks belong.
    _registry_listener: pipewire::registry::Listener,
    _core_listener: pipewire::core::Listener,
    _registry: RegistryRc,
    _core: CoreRc,
    loop_: LoopRc,
    state: Rc<State>,
}

impl Monitor {
    pub(crate) fn connect(fd: OwnedFd, node: u32) -> Result<Self, Failure> {
        if node == 0 {
            return Err(Failure::Protocol);
        }
        pipewire::init();
        let loop_ = LoopRc::new(None).map_err(|_| Failure::Connect)?;
        let context = ContextRc::new(&loop_, None).map_err(|_| Failure::Connect)?;
        // The library consumes this FD on both success and failure. Never fall
        // back to Context::connect (which would use ambient PipeWire access).
        let core = context
            .connect_fd_rc(fd, None)
            .map_err(|_| Failure::Connect)?;
        let registry = core.get_registry_rc().map_err(|_| Failure::Connect)?;
        let state = Rc::new(State::default());
        let globals = state.clone();
        let removals = state.clone();
        let registry_listener = registry
            .add_listener_local()
            .global(move |global| {
                globals.global(
                    global.id == node,
                    global.type_ == pipewire::types::ObjectType::Node
                        && global
                            .permissions
                            .contains(pipewire::permissions::PermissionFlags::R),
                );
            })
            .global_remove(move |id| removals.removed(id == node))
            .register();
        let expected = Rc::new(Cell::new(None));
        let sequence = expected.clone();
        let done = state.clone();
        let errors = state.clone();
        let core_listener = core
            .add_listener_local()
            .done(move |id, seq| {
                if id == pipewire::core::PW_ID_CORE && sequence.get() == Some(seq) {
                    done.barrier.set(true);
                }
            })
            .error(move |_, _, _, _| errors.revoked.set(true))
            .register();
        expected.set(Some(core.sync(0).map_err(|_| Failure::Connect)?));
        Ok(Self {
            _registry_listener: registry_listener,
            _core_listener: core_listener,
            _registry: registry,
            _core: core,
            loop_,
            state,
        })
    }

    // Nonblocking dispatch; the caller retains its original deadline/context.
    // Both guards run even when native dispatch observes an error.
    pub(crate) fn poll(
        &self,
        guard: &mut impl FnMut() -> Result<(), Failure>,
    ) -> Result<bool, Failure> {
        if let Err(error) = guard() {
            self.state.revoked.set(true);
            return Err(error);
        }
        if self.state.revoked.get() {
            return Err(Failure::Revoked);
        }
        if self.loop_.iterate(pipewire::loop_::Timeout::None) < 0 {
            self.state.revoked.set(true);
        }
        if let Err(error) = guard() {
            self.state.revoked.set(true);
            return Err(error);
        }
        self.state.ready()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::net::UnixStream,
        time::{Duration, Instant},
    };

    #[test]
    fn barrier_requires_selected_readable_node() {
        let state = State::default();
        state.global(false, true);
        assert_eq!(state.ready(), Ok(false));
        state.barrier.set(true);
        assert_eq!(state.ready(), Err(Failure::Revoked));
        state.global(true, true);
        assert_eq!(state.ready(), Err(Failure::Revoked));
        let state = State::default();
        state.global(true, false);
        state.barrier.set(true);
        assert_eq!(state.ready(), Err(Failure::Revoked));
    }

    #[test]
    fn removal_and_reused_id_never_revive_selection() {
        for remove_before_global in [false, true] {
            let state = State::default();
            if remove_before_global {
                state.removed(true);
            }
            state.global(true, true);
            state.barrier.set(true);
            if !remove_before_global {
                assert_eq!(state.ready(), Ok(true));
            }
            state.removed(false);
            state.removed(true);
            state.global(true, true);
            assert_eq!(state.ready(), Err(Failure::Revoked));
        }
    }

    #[test]
    fn registry_events_are_bounded() {
        let state = State::default();
        state.global(true, true);
        for _ in 1..MAX_GLOBALS {
            state.global(false, true);
        }
        state.barrier.set(true);
        assert_eq!(state.ready(), Ok(true));
        state.global(false, true);
        assert_eq!(state.ready(), Err(Failure::Revoked));
    }

    #[test]
    fn closed_granted_connection_fails_without_ambient_fallback() {
        let (client, server) = UnixStream::pair().unwrap();
        drop(server);
        let monitor = match Monitor::connect(client.into(), 7) {
            Ok(monitor) => monitor,
            Err(Failure::Connect) => return,
            Err(other) => panic!("unexpected refusal: {other:?}"),
        };
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match monitor.poll(&mut || Ok(())) {
                Err(Failure::Revoked) => break,
                Ok(false) => assert!(Instant::now() < until),
                other => panic!("closed connection became ready: {other:?}"),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(monitor.poll(&mut || Ok(())), Err(Failure::Revoked));
    }

    #[test]
    fn caller_cancellation_is_sticky() {
        let (client, _server) = UnixStream::pair().unwrap();
        let monitor = Monitor::connect(client.into(), 7).unwrap();
        assert_eq!(
            monitor.poll(&mut || Err(Failure::Cancelled)),
            Err(Failure::Cancelled)
        );
        assert_eq!(monitor.poll(&mut || Ok(())), Err(Failure::Revoked));
    }

    #[test]
    #[ignore = "requires explicitly owned private PipeWire daemon, node and loss supervision"]
    fn private_daemon_node_lifetime() {
        assert_eq!(
            std::env::var("WBG_RUN_PIPEWIRE_MONITOR").as_deref(),
            Ok("1")
        );
        let root = std::path::PathBuf::from(std::env::var_os("WBG_PIPEWIRE_ROOT").unwrap());
        let mode = std::env::var("WBG_PIPEWIRE_MODE").unwrap();
        assert!(matches!(mode.as_str(), "remove" | "disconnect" | "missing"));
        let node = std::env::var("WBG_PIPEWIRE_NODE").unwrap().parse().unwrap();
        let socket = UnixStream::connect(root.join("pipewire-0")).unwrap();
        let monitor = Monitor::connect(socket.into(), node).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut guard = || {
            if Instant::now() < deadline {
                Ok(())
            } else {
                Err(Failure::Expired)
            }
        };
        loop {
            let result = monitor.poll(&mut guard);
            if mode == "missing" {
                match result {
                    Err(Failure::Revoked) => break,
                    Ok(false) => (),
                    other => panic!("missing node accepted or timed out: {other:?}"),
                }
            } else {
                match result {
                    Ok(true) => {
                        std::fs::write(root.join("ready"), b"ready").unwrap();
                        break;
                    }
                    Ok(false) => (),
                    other => panic!("selected node not ready: {other:?}"),
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if mode != "missing" {
            loop {
                match monitor.poll(&mut guard) {
                    Err(Failure::Revoked) => break,
                    Ok(true) => (),
                    other => panic!("selection lost without revocation: {other:?}"),
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(monitor.poll(&mut || Ok(())), Err(Failure::Revoked));
        drop(monitor);
        std::fs::write(root.join("terminal"), b"revoked").unwrap();
    }
}
