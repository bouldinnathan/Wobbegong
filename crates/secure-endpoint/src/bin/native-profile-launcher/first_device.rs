//! Guided native account setup and unlock for the full tool build.
use super::{authentication, config, creation, desktop, prepare};
use config::format::ConfiguredRole;
use rustix::{
    fs::{self, CWD, Mode, OFlags, ResolveFlags},
    process::{getegid, geteuid, getgid, getuid},
    thread::{capabilities, set_capabilities},
};
use std::{
    env,
    io::{self, BufRead, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

type Result<T> = std::result::Result<T, &'static str>;
const CANCELLED: &str = "Cancelled. No account was created or unlocked.";
const TERMINAL: &str = "Use a private terminal as your desktop user without redirected input, output, extra file descriptors or elevated privileges.";
const DIRECTORY: &str = ".wobbegong-native-profile";
const OCCUPIED: &str = "The first-device folder already exists or is inaccessible. Keep it intact and inspect the existing profile before continuing.";
const PROFILE: &str = "Choose an existing native profile with a private profile.conf. Finish account creation or device recovery first.";
const DISPLAY: &str = "Open this profile from its original trusted Wayland session.";

fn check_process() -> Result<()> {
    if getuid().is_root()
        || getuid() != geteuid()
        || getgid() != getegid()
        || !io::stdin().is_terminal()
        || !io::stdout().is_terminal()
        || !io::stderr().is_terminal()
    {
        return Err(TERMINAL);
    }
    // The only fourth descriptor here should be the directory iterator itself.
    let mut fds = std::fs::read_dir("/proc/self/fd")
        .map_err(|_| TERMINAL)?
        .take(5);
    if fds
        .try_fold(0, |n, entry| entry.map(|_| n + 1))
        .map_err(|_| TERMINAL)?
        != 4
    {
        return Err(TERMINAL);
    }
    let mut caps = capabilities(None).map_err(|_| TERMINAL)?;
    if !caps.effective.is_empty() || !caps.permitted.is_empty() {
        return Err(TERMINAL);
    }
    if !caps.inheritable.is_empty() {
        caps.inheritable = rustix::thread::CapabilitySet::empty();
        set_capabilities(None, caps).map_err(|_| TERMINAL)?;
    }
    Ok(())
}

fn question(
    input: &mut impl BufRead,
    output: &mut impl Write,
    prompt: &str,
    limit: u64,
) -> Result<String> {
    write!(output, "{prompt} ")
        .and_then(|()| output.flush())
        .map_err(|_| TERMINAL)?;
    let mut line = String::new();
    input
        .take(limit + 1)
        .read_line(&mut line)
        .map_err(|_| CANCELLED)?;
    if line.pop() != Some('\n') || line.is_empty() {
        return Err(CANCELLED);
    }
    Ok(line)
}

fn review<const N: usize>(
    mut input: impl BufRead,
    mut output: impl Write,
    programs: [&str; N],
    confirmation: &str,
    action: &str,
) -> Result<[String; N]> {
    let mut ask = |prompt: &str| question(&mut input, &mut output, prompt, 64);
    if ask("Do you trust this Wayland desktop to show private account details? Type yes [no].")?
        != "yes"
        || ask(
            "Do you trust the configured local authentication service and PAM policy? Type yes [no].",
        )? != "yes"
    {
        return Err(CANCELLED);
    }
    let mut digests = [const { String::new() }; N];
    for (value, program) in digests.iter_mut().zip(programs) {
        *value = ask(&format!(
            "Paste the independently authorized SHA-256 for the {program}."
        ))?;
        if !config::hex32(value).is_ok_and(|bytes| bytes != [0; 32]) {
            return Err(
                "Use exactly 64 lowercase hexadecimal digits from the independent review. Cancelled.",
            );
        }
    }
    if ask(confirmation)? != action {
        return Err(CANCELLED);
    }
    Ok(digests)
}

pub(super) fn approvals(input: impl BufRead, output: impl Write) -> Result<[String; 7]> {
    review(
        input,
        output,
        [
            "renderer",
            "credential host",
            "graphical prompt",
            "authentication worker",
            "exec helper",
            "pam_unix module",
            "unix_chkpwd helper",
        ],
        "To prepare slot 1 and open the graphical authentication prompt, type create [cancel].",
        "create",
    )
}

pub(super) fn unlock_approvals(input: impl BufRead, output: impl Write) -> Result<[String; 6]> {
    review(
        input,
        output,
        [
            "renderer",
            "graphical prompt",
            "authentication worker",
            "exec helper",
            "pam_unix module",
            "unix_chkpwd helper",
        ],
        "To open the locked native client, type open [cancel].",
        "open",
    )
}

pub(super) fn create_directory(home: &Path) -> Result<()> {
    let parent = fs::openat2(
        CWD,
        home,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )
    .map_err(|_| OCCUPIED)?;
    let info = fs::fstat(&parent).map_err(|_| OCCUPIED)?;
    if info.st_uid != geteuid().as_raw() || info.st_mode & 0o022 != 0 {
        return Err(OCCUPIED);
    }
    // mkdirat is exclusive even if a file appeared during the prompts.
    fs::mkdirat(&parent, DIRECTORY, Mode::RWXU).map_err(|_| OCCUPIED)
}

fn home() -> Result<PathBuf> {
    env::var("HOME")
        .ok()
        .and_then(|s| config::absolute_path(&s).ok())
        .ok_or("Check your local home directory.")
}

fn setup() -> Result<()> {
    check_process()?;
    let home = home()?;
    let directory = home.join(DIRECTORY);
    if !std::fs::symlink_metadata(&directory).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        return Err(OCCUPIED);
    }
    let configuration = directory.join("profile.conf");
    let tools = env::current_exe().map_err(|_| "Cannot locate the installed native tools.")?;
    let tool = |name| tools.with_file_name(name).into_os_string();
    let display =
        desktop::current_display().map_err(|_| "Start setup from your local Wayland desktop.")?;
    eprintln!(
        "Create a new, separate native Linux account in ~/.wobbegong-native-profile. This cannot import or recover a browser vault. Production messaging is disabled."
    );
    eprintln!(
        "Keep this device and its keyring. Losing every recovery-capable device means losing access. There is no password reset for this account."
    );
    eprintln!(
        "Use the seven digests from an independent review. Enter your login password only in the graphical prompt. Press Enter at any question to cancel."
    );
    let [client, host, prompt, worker, exec, module, helper] =
        approvals(io::stdin().lock(), io::stderr().lock())?;
    let invalid = "Check the native installation, home directory and Wayland session.";
    let preparation = prepare::arguments([
        "--prepare-new-profile".into(),
        configuration.clone().into_os_string(),
        "--client".into(),
        tool("wobbegong-encrypted-profile-client"),
        "--wayland".into(),
        display.clone().into_os_string(),
        "--database".into(),
        directory.join("vault.db").into_os_string(),
        "--authorize-client-sha256".into(),
        client.clone().into(),
        "--trust-configured-wayland-desktop".into(),
    ])
    .map_err(|_| invalid)?;
    let arguments = creation::parse([
        "--create-profile-config".into(),
        configuration.into_os_string(),
        "--slot".into(),
        "1".into(),
        "--host".into(),
        tool("wobbegong-authentication-ceremony-host"),
        "--prompt".into(),
        tool("wobbegong-authentication-prompt"),
        "--worker".into(),
        tool("wobbegong-native-authentication-worker"),
        "--exec-helper".into(),
        tool("wobbegong-client-exec-evidence"),
        "--counter-directory".into(),
        "/run/wobbegong-attempts-v1".into(),
        "--counter-socket".into(),
        "attempt.sock".into(),
        "--authorize-client-sha256".into(),
        client.into(),
        "--authorize-host-sha256".into(),
        host.into(),
        "--authorize-prompt-sha256".into(),
        prompt.into(),
        "--authorize-worker-sha256".into(),
        worker.into(),
        "--authorize-exec-sha256".into(),
        exec.into(),
        "--authorize-pam-module-sha256".into(),
        module.into(),
        "--authorize-pam-helper-sha256".into(),
        helper.into(),
        "--trust-configured-wayland-desktop".into(),
        "--trust-configured-authentication-service".into(),
    ])
    .map_err(|_| invalid)?;
    creation::run_with_setup(&arguments, || {
        prepare::publish_document(&preparation, || {
            if desktop::current_display().as_ref() != Ok(&display) {
                return Err(());
            }
            create_directory(&home).map_err(|_| ())
        }).map(Some)
    }).map_err(|stage| {
        eprintln!("Setup stopped during {}.", stage.description());
        match stage {
            creation::FailureStage::Programs => "Check the complete native installation and the independently authorized program digests.",
            creation::FailureStage::AttemptService => "Ask the administrator to check the protected attempt service and your user provisioning.",
            _ => "Creation was refused or completion is uncertain. Check the renderer authorization and inspect ~/.wobbegong-native-profile before retrying. Keep any existing files.",
        }
    })
}

pub(super) fn invoke() -> ExitCode {
    match setup() {
        Ok(()) => {
            eprintln!(
                "Account created. Slot 1 is locked and unselected. Keep ~/.wobbegong-native-profile/profile.conf for unlock and device recovery."
            );
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn select_profile(choice: &str) -> Result<(PathBuf, Option<ConfiguredRole>)> {
    let (folder, role) = match choice {
        "first" => (DIRECTORY, ConfiguredRole::FirstDevice),
        "recovered" => (".wobbegong-recovery", ConfiguredRole::RecoveredDevice),
        path => return Ok((config::absolute_path(path).map_err(|_| PROFILE)?, None)),
    };
    Ok((home()?.join(folder).join("profile.conf"), Some(role)))
}

pub(super) fn check_selection(
    configuration: &config::Configuration,
    expected: Option<ConfiguredRole>,
    display: &Path,
    bin: &Path,
) -> Result<()> {
    authentication::existing_profiles(configuration).map_err(|_| PROFILE)?;
    // The two guided locations have exactly one known slot and role.
    // An explicitly chosen file may contain several existing slots.
    if expected.is_some() && configuration.roles != [expected, None, None, None] {
        return Err(
            "This profile does not match the device you selected. Check its configuration.",
        );
    }
    if display.as_os_str() != std::ffi::OsStr::new(&configuration.desktop) {
        return Err(DISPLAY);
    }
    if configuration.client != bin.join("wobbegong-encrypted-profile-client") {
        return Err("Use the native installation configured for this profile.");
    }
    Ok(())
}

fn open() -> Result<()> {
    check_process()?;
    let display = desktop::current_display().map_err(|_| DISPLAY)?;
    let executable = env::current_exe().map_err(|_| "Cannot locate the installed native tools.")?;
    let bin = executable.parent().ok_or(PROFILE)?;
    eprintln!(
        "Open a native Linux account. Browser vaults are separate. Production messaging is disabled. Press Enter at any question to cancel."
    );
    let choice = question(
        &mut io::stdin().lock(),
        &mut io::stderr().lock(),
        "Type first for the original device, recovered for its replacement, or enter the full path to a native profile.conf.",
        4096,
    )?;
    let (path, role) = select_profile(&choice)?;
    let mut file = config::open_regular(&path).map_err(|_| PROFILE)?;
    let reviewed = config::read_document(&mut file).map_err(|_| PROFILE)?;
    drop(file);
    let configuration = config::parse(&reviewed).map_err(|_| PROFILE)?;
    check_selection(&configuration, role, &display, bin)?;
    drop(configuration);
    eprintln!(
        "Use the six digests from the independent review. Enter your login password only in the graphical prompt."
    );
    let digests = unlock_approvals(io::stdin().lock(), io::stderr().lock())?;
    let arguments =
        authentication::installed(path, bin.to_owned(), digests).map_err(|_| PROFILE)?;
    if desktop::current_display().map_err(|_| DISPLAY)? != display {
        return Err(DISPLAY);
    }
    eprintln!(
        "Choose Refresh profiles, select a slot and choose Unlock selected profile. Account recovery is available after unlock."
    );
    super::run_checked(&arguments, None, Some(reviewed))
        .map_err(|_| "The native session did not complete. Check that the profile exists, the installed tools are authorized and the protected authentication service is running.")
}

pub(super) fn open_profile() -> ExitCode {
    match open() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
