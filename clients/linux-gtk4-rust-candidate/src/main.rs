//! Experimental synthetic comparison client; no secure-client connection.
#![forbid(unsafe_code)]
mod application;
mod diagnostics_file;
mod diagnostics_ui;
mod file_picker_owner;
mod file_picker_ui;
mod model;
mod native_external;
mod persistence;
mod portal_attempt;
mod portal_frame;
mod portal_owner;
mod portal_protocol;
mod portal_transport;
mod portal_ui;
mod portal_window;
mod ui;

use gtk::prelude::*;

fn main() -> gtk::glib::ExitCode {
    let Ok(input) = application::arguments(std::env::args_os()) else {
        eprintln!("Synthetic candidate input refused.");
        return gtk::glib::ExitCode::FAILURE;
    };
    let mut args = vec!["wobbegong-gtk-rust-candidate".to_owned()];
    if let Some(link) = input.as_ref().and_then(application::Input::argument) {
        args.extend(["--".to_owned(), link.to_owned()]);
    }
    let app = gtk::Application::builder()
        .application_id("org.wobbegong.GtkRustCandidate")
        .flags(gtk::gio::ApplicationFlags::HANDLES_COMMAND_LINE)
        .build();
    application::configure(
        &app,
        gtk::glib::user_data_dir().join("wobbegong-synthetic-gtk"),
    );
    app.run_with_args(&args)
}
