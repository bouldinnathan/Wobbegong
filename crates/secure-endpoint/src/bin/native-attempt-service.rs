//! Explicit root counter executable; never a PAM worker or an unlock authority.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[path = "native-attempt-service/runtime.rs"]
mod runtime;
#[cfg(all(test, target_os = "linux"))]
#[path = "native-attempt-service/tests.rs"]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Action {
    Help,
    Serve,
    Provision(u32),
}

fn parse(args: &[String]) -> Result<Action, ()> {
    match args {
        [value] if value == "--help" => Ok(Action::Help),
        [value] if value == "serve" => Ok(Action::Serve),
        [command, value]
            if command == "provision"
                && !value.is_empty()
                && value.len() <= 10
                && !value.starts_with('0')
                && value.bytes().all(|b| b.is_ascii_digit()) =>
        {
            let uid = value.parse().map_err(|_| ())?;
            if matches!(uid, 0 | 65534 | u32::MAX) {
                return Err(());
            }
            Ok(Action::Provision(uid))
        }
        _ => Err(()),
    }
}

fn entry() -> Result<(), ()> {
    let mut args = Vec::new();
    for arg in std::env::args_os().skip(1).take(3) {
        let text = arg.to_str().ok_or(())?;
        if text.len() > 32 {
            return Err(());
        }
        args.push(text.to_owned());
    }
    let action = parse(&args)?;
    if action == Action::Help {
        println!(
            "Usage: wobbegong-native-attempt-service --help | serve | provision UID\nFixed protected paths only; explicit provisioning never resets an existing account.\nCandidate executable, not installation, confinement, authentication or unlock approval."
        );
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    return runtime::run(action);
    #[cfg(not(target_os = "linux"))]
    Err(())
}

fn main() {
    if entry().is_err() {
        eprintln!("authentication attempt service unavailable");
        std::process::exit(1);
    }
}
