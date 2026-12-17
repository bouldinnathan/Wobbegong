//! Test-only native unsupported-search peer with an actual public GTK renderer.
#![forbid(unsafe_code)]

use gtk::{gdk, glib, prelude::*};
use session::{
    GuiCommandQueuedV1, GuiPeerProgressV1, LinuxGuiPeerV1, PeerRequestEventV1,
    ProtocolQueueResultV1, StoragePoolV1,
};
use std::time::{Duration, Instant};

struct Renderer {
    window: gtk::Window,
    display: gdk::Display,
}

impl Renderer {
    fn mapped(&self) -> Result<bool, ()> {
        if !gtk::is_initialized_main_thread()
            || self.display.is_closed()
            || gdk::Display::default().as_ref() != Some(&self.display)
            || gtk::prelude::WidgetExt::display(&self.window) != self.display
        {
            return Err(());
        }
        if !self.window.is_mapped() {
            return Ok(false);
        }
        let surface = self.window.surface().ok_or(())?;
        if surface.is_destroyed() || surface.display() != self.display {
            return Err(());
        }
        Ok(true)
    }
}

impl Drop for Renderer {
    fn drop(&mut self) {
        self.window.destroy();
        if !self.display.is_closed() {
            self.display.close();
        }
    }
}

fn dispatch(context: &glib::MainContext, began: Instant) -> Result<(), ()> {
    for _ in 0..16 {
        if began.elapsed() >= Duration::from_secs(12) {
            return Err(());
        }
        if !context.iteration(false) {
            break;
        }
    }
    std::thread::sleep(Duration::from_millis(1));
    Ok(())
}

fn refuse(
    peer: &mut LinuxGuiPeerV1,
    renderer: &Renderer,
    context: &glib::MainContext,
    began: Instant,
) -> Result<(), ()> {
    use contract::command::{
        CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1,
    };
    use contract::response::RefusalV1;
    let draft = [7; 16];
    let command = UntrustedCommandV1::Search {
        conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &draft)
            .map_err(|_| ())?,
        query: "public fixture",
        count: 1,
        cursor: None,
    };
    if !renderer.mapped()? {
        return Err(());
    }
    let GuiCommandQueuedV1::Queued { request_number } =
        peer.queue_command(command).map_err(|_| ())?
    else {
        return Err(());
    };
    loop {
        dispatch(context, began)?;
        if !renderer.mapped()? {
            return Err(());
        }
        peer.poll_once().map_err(|_| ())?;
        if let Some(event) = peer.with_next_event(|event| event).map_err(|_| ())? {
            if !matches!(event, PeerRequestEventV1::Rejected {
                request_number: observed, command: CommandKindV1::Search,
                refusal: RefusalV1::Unsupported,
            } if observed == request_number)
            {
                return Err(());
            }
            // Exact encrypted rejection consumed before the fixed rendezvous.
            rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::STOP)
                .map_err(|_| ())?;
            return Err(());
        }
    }
}

fn run() -> Result<(), ()> {
    let began = Instant::now();
    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let storage = pool.attach().map_err(|_| ())?;
    let (mut peer, desktop) =
        LinuxGuiPeerV1::from_inherited_trusted_desktop_bootstrap_with_renderer_startup(storage)
            .map_err(|_| ())?;
    let display = wobbegong_secure_client_gtk_control::open_trusted_desktop_wayland_v1(&desktop)
        .map_err(|_| ())?;
    let context = glib::MainContext::default();
    let _context_owner = context.acquire().map_err(|_| ())?;
    let window = gtk::Window::builder()
        .title("Wobbegong — unsupported test")
        .default_width(480)
        .default_height(160)
        .build();
    window.set_child(Some(&gtk::Label::new(Some(
        "Public unsupported test fixture",
    ))));
    let renderer = Renderer { window, display };
    renderer.window.present();
    let mut reported = false;
    loop {
        dispatch(&context, began)?;
        if !reported {
            if began.elapsed() >= Duration::from_secs(5) {
                return Err(());
            }
            if peer.renderer_transport_ready().map_err(|_| ())? && renderer.mapped()? {
                reported =
                    peer.report_renderer_setup().map_err(|_| ())? == ProtocolQueueResultV1::Queued;
            }
        } else if peer.poll_once().map_err(|_| ())? == GuiPeerProgressV1::Encrypted {
            return refuse(&mut peer, &renderer, &context, began);
        }
    }
}

fn main() -> std::process::ExitCode {
    if run().is_ok() {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::from(71)
    }
}
