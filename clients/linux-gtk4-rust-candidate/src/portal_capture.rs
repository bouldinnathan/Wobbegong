//! Experimental capture on an already-authorized `PipeWire` remote only.
#![forbid(unsafe_code)]
use crate::portal_frame::{
    Format, Frame, Layout, MAX_DIMENSION, MAX_FRAME_BYTES, MAX_MAPPING_BYTES, Slot,
};
use pipewire::{
    context::ContextRc,
    core::CoreRc,
    loop_::LoopRc,
    properties::properties,
    registry::RegistryRc,
    spa,
    stream::{StreamFlags, StreamListener, StreamRc, StreamState},
};
use std::{
    cell::{Cell, RefCell},
    io::Cursor,
    os::fd::OwnedFd,
    rc::Rc,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Connect,
    Protocol,
    Revoked,
}

#[derive(Default)]
struct State {
    revoked: Cell<bool>,
    reason: Cell<&'static str>,
    armed: Cell<bool>,
    seen: Cell<bool>,
    barrier: Cell<bool>,
    globals: Cell<u32>,
    callbacks: Cell<u32>,
    pending: Cell<bool>,
    slot: RefCell<Slot>,
}
impl State {
    fn refuse(&self, reason: &'static str) {
        if self.reason.get().is_empty() {
            self.reason.set(reason);
        }
        self.revoke();
    }
    fn revoke(&self) {
        self.revoked.set(true);
        self.pending.set(false);
        self.armed.set(false);
        self.slot.borrow_mut().revoke();
    }
    fn copy(&self, data: &[u8], layout: Layout) {
        if !self.armed.get() || self.revoked.get() {
            self.revoke();
            return;
        }
        let count = self.callbacks.get().saturating_add(1);
        self.callbacks.set(count);
        if count > 32 {
            self.revoke();
            return;
        }
        let accepted = self
            .slot
            .borrow_mut()
            .update(data, layout, &mut || {
                self.armed.get() && !self.revoked.get()
            })
            .is_ok();
        if accepted {
            self.pending.set(true);
        } else {
            self.revoke();
        }
    }
}

struct StreamData {
    state: Rc<State>,
    layout: Option<Layout>,
}

pub struct Capture {
    // Detach listeners before their native owners; stream owns its core.
    _stream_listener: StreamListener<StreamData>,
    _registry_listener: pipewire::registry::Listener,
    _core_listener: pipewire::core::Listener,
    _stream: StreamRc,
    _registry: RegistryRc,
    _core: CoreRc,
    loop_: LoopRc,
    state: Rc<State>,
}

impl Capture {
    pub fn ready(&self) -> bool {
        !self.state.revoked.get() && self.state.barrier.get() && self.state.seen.get()
    }
    pub fn connect(fd: OwnedFd, node: u32) -> Result<Self, Error> {
        if node == 0 || node == u32::MAX {
            return Err(Error::Protocol);
        }
        pipewire::init();
        let loop_ = LoopRc::new(None).map_err(|_| Error::Connect)?;
        let context = ContextRc::new(&loop_, None).map_err(|_| Error::Connect)?;
        let core = context
            .connect_fd_rc(fd, None)
            .map_err(|_| Error::Connect)?;
        let registry = core.get_registry_rc().map_err(|_| Error::Connect)?;
        let state = Rc::new(State::default());
        let added = state.clone();
        let removed = state.clone();
        let registry_listener = registry
            .add_listener_local()
            .global(move |g| {
                let count = added.globals.get().saturating_add(1);
                added.globals.set(count);
                if count > 128
                    || (g.id == node
                        && (g.type_ != pipewire::types::ObjectType::Node
                            || !g
                                .permissions
                                .contains(pipewire::permissions::PermissionFlags::R)
                            || added.seen.replace(true)))
                {
                    added.refuse("registry-admission");
                }
            })
            .global_remove(move |id| {
                if id == node {
                    removed.refuse("registry-removal");
                }
            })
            .register();
        let sequence = Rc::new(Cell::new(None));
        let expected = sequence.clone();
        let done = state.clone();
        let failed = state.clone();
        let core_listener = core
            .add_listener_local()
            .done(move |id, seq| {
                if id == pipewire::core::PW_ID_CORE && expected.get() == Some(seq) {
                    done.barrier.set(true);
                    if !done.seen.get() {
                        done.refuse("selected-node-missing");
                    }
                }
            })
            .error(move |_, _, _, _| failed.refuse("core-error"))
            .register();
        let stream = StreamRc::new(
            core.clone(),
            "Wobbegong authorized preview",
            properties! {
                *pipewire::keys::MEDIA_TYPE => "Video",
                *pipewire::keys::MEDIA_CATEGORY => "Capture",
                *pipewire::keys::MEDIA_ROLE => "Screen",
            },
        )
        .map_err(|_| Error::Connect)?;
        let stream_listener = stream
            .add_local_listener_with_user_data(StreamData {
                state: state.clone(),
                layout: None,
            })
            .state_changed(|_, data, _, new| {
                if matches!(new, StreamState::Error(_) | StreamState::Unconnected) {
                    data.state.refuse("stream-state");
                }
            })
            .param_changed(|_, data, id, pod| changed_format(data, id, pod))
            .process(copy_buffer)
            .register()
            .map_err(|_| Error::Connect)?;
        let bytes = formats()?;
        let mut params = [spa::pod::Pod::from_bytes(&bytes).ok_or(Error::Protocol)?];
        stream
            .connect(
                spa::utils::Direction::Input,
                Some(node),
                StreamFlags::AUTOCONNECT
                    | StreamFlags::MAP_BUFFERS
                    | StreamFlags::DONT_RECONNECT
                    | StreamFlags::NO_CONVERT,
                &mut params,
            )
            .map_err(|_| Error::Connect)?;
        sequence.set(Some(core.sync(0).map_err(|_| Error::Connect)?));
        Ok(Self {
            _stream_listener: stream_listener,
            _registry_listener: registry_listener,
            _core_listener: core_listener,
            _stream: stream,
            _registry: registry,
            _core: core,
            loop_,
            state,
        })
    }

    /// No new deadline. The owner must supply its original consent/lifetime check.
    pub fn poll(
        &mut self,
        guard: &mut impl FnMut() -> bool,
        mut publish: impl FnMut(Frame<'_>),
    ) -> Result<bool, Error> {
        if self.state.revoked.get() || !guard() {
            self.state.revoke();
            return Err(Error::Revoked);
        }
        self.state.callbacks.set(0);
        self.state.armed.set(true);
        let result = self.loop_.iterate(pipewire::loop_::Timeout::None);
        self.state.armed.set(false);
        let current = guard();
        if result < 0 || !current || self.state.revoked.get() {
            self.state.revoke();
            return Err(Error::Revoked);
        }
        if !self.state.barrier.get() || !self.state.seen.get() {
            return Ok(false);
        }
        if self.state.pending.replace(false) {
            {
                let slot = self.state.slot.borrow();
                let frame = slot.current().ok_or(Error::Protocol)?;
                publish(frame);
            }
            if !guard() {
                self.state.revoke();
                return Err(Error::Revoked);
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

fn changed_format(data: &mut StreamData, id: u32, pod: Option<&spa::pod::Pod>) {
    if id != spa::param::ParamType::Format.as_raw() {
        return;
    }
    let Some(pod) = pod else {
        data.state.refuse("format-cleared");
        return;
    };
    let mut info = spa::param::video::VideoInfoRaw::new();
    if data.layout.is_some()
        || spa::param::format_utils::parse_format(pod).ok()
            != Some((
                spa::param::format::MediaType::Video,
                spa::param::format::MediaSubtype::Raw,
            ))
        || info.parse(pod).is_err()
    {
        data.state.refuse("format-parse-or-repeat");
        return;
    }
    let format = match info.format() {
        spa::param::video::VideoFormat::BGRA => Format::Bgra,
        spa::param::video::VideoFormat::BGRx => Format::Bgrx,
        spa::param::video::VideoFormat::RGBA => Format::Rgba,
        spa::param::video::VideoFormat::RGBx => Format::Rgbx,
        _ => {
            data.state.refuse("format-unsupported");
            return;
        }
    };
    let size = info.size();
    if size.width == 0
        || size.height == 0
        || size.width > MAX_DIMENSION
        || size.height > MAX_DIMENSION
        || u64::from(size.width) * u64::from(size.height) * 4 > MAX_FRAME_BYTES as u64
        || !info.flags().is_empty()
    {
        data.state.refuse("format-layout");
        return;
    }
    data.layout = Some(Layout {
        width: size.width,
        height: size.height,
        format,
        offset: 0,
        size: 0,
        stride: 0,
    });
}

fn copy_buffer(stream: &pipewire::stream::Stream, data: &mut StreamData) {
    let Some(mut buffer) = stream.dequeue_buffer() else {
        return;
    };
    if data.state.revoked.get() {
        return;
    }
    let Some(layout) = data.layout else {
        data.state.refuse("format-missing");
        return;
    };
    let planes = buffer.datas_mut();
    if planes.len() != 1 {
        data.state.refuse("plane-count");
        return;
    }
    let plane = &mut planes[0];
    if !matches!(
        plane.type_(),
        spa::buffer::DataType::MemPtr | spa::buffer::DataType::MemFd
    ) {
        data.state.refuse("plane-type");
        return;
    }
    if plane.as_raw().chunk.is_null() {
        data.state.refuse("plane-chunk");
        return;
    }
    if u64::from(plane.as_raw().maxsize) > MAX_MAPPING_BYTES as u64 {
        data.state.refuse("plane-size");
        return;
    }
    if !plane.flags().contains(spa::buffer::DataFlags::READABLE) {
        data.state.refuse("plane-readable");
        return;
    }
    let chunk = plane.chunk();
    if !chunk.flags().is_empty() {
        data.state.refuse("chunk-flags");
        return;
    }
    let layout = Layout {
        offset: chunk.offset(),
        size: chunk.size(),
        stride: chunk.stride(),
        ..layout
    };
    let Some(bytes) = plane.data_readonly() else {
        data.state.refuse("unmapped");
        return;
    };
    data.state.copy(bytes, layout);
    // Buffer's Drop returns it before the caller publishes owned pixels.
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.state.revoke();
    }
}

fn formats() -> Result<Vec<u8>, Error> {
    use spa::{
        param::format::{FormatProperties as P, MediaSubtype, MediaType},
        param::{ParamType, video::VideoFormat},
        pod::{Value, serialize::PodSerializer},
        utils::{Rectangle, SpaTypes},
    };
    let object = spa::pod::object!(
        SpaTypes::ObjectParamFormat,
        ParamType::EnumFormat,
        spa::pod::property!(P::MediaType, Id, MediaType::Video),
        spa::pod::property!(P::MediaSubtype, Id, MediaSubtype::Raw),
        spa::pod::property!(
            P::VideoFormat,
            Choice,
            Enum,
            Id,
            VideoFormat::BGRx,
            VideoFormat::BGRx,
            VideoFormat::BGRA,
            VideoFormat::RGBx,
            VideoFormat::RGBA
        ),
        spa::pod::property!(
            P::VideoSize,
            Choice,
            Range,
            Rectangle,
            Rectangle {
                width: 1280,
                height: 720
            },
            Rectangle {
                width: 1,
                height: 1
            },
            Rectangle {
                width: MAX_DIMENSION,
                height: MAX_DIMENSION
            }
        )
    );
    PodSerializer::serialize(Cursor::new(Vec::new()), &Value::Object(object))
        .map(|value| value.0.into_inner())
        .map_err(|_| Error::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_callbacks_require_dispatch_and_have_a_budget() {
        let state = State::default();
        let layout = Layout {
            width: 1,
            height: 1,
            format: Format::Bgrx,
            offset: 0,
            size: 4,
            stride: 4,
        };
        state.copy(&[1; 4], layout);
        assert!(state.revoked.get());
        let state = State::default();
        state.armed.set(true);
        for _ in 0..32 {
            state.copy(&[2; 4], layout);
            assert!(!state.revoked.get());
        }
        state.copy(&[3; 4], layout);
        assert!(state.revoked.get());
        assert!(state.slot.borrow().current().is_none());
        assert!(!state.pending.get());
    }
    #[test]
    fn closed_grant_never_falls_back_to_ambient_connection() {
        let (client, server) = std::os::unix::net::UnixStream::pair().unwrap();
        drop(server);
        let mut capture = match Capture::connect(client.into(), 7) {
            Ok(v) => v,
            Err(Error::Connect) => return,
            Err(e) => panic!("{e:?}"),
        };
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let result = capture.poll(&mut || std::time::Instant::now() < end, |_| {
                panic!("closed grant published pixels")
            });
            if result == Err(Error::Revoked) {
                break;
            }
            assert_eq!(result, Ok(false));
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    #[test]
    fn wildcard_node_is_refused_before_native_connection() {
        for node in [0, u32::MAX] {
            let (client, _server) = std::os::unix::net::UnixStream::pair().unwrap();
            assert!(matches!(
                Capture::connect(client.into(), node),
                Err(Error::Protocol)
            ));
        }
    }
    #[test]
    fn format_pod_is_valid_video_raw() {
        let bytes = formats().unwrap();
        assert_eq!(
            spa::param::format_utils::parse_format(spa::pod::Pod::from_bytes(&bytes).unwrap())
                .unwrap(),
            (
                spa::param::format::MediaType::Video,
                spa::param::format::MediaSubtype::Raw
            )
        );
    }
}
