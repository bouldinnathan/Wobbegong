//! Regression checks for desktop and daemon launch behavior.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

const DESKTOP: &str = env!("CARGO_BIN_EXE_wobbegong");
const DAEMON: &str = env!("CARGO_BIN_EXE_wbgd");
const CLI: &str = env!("CARGO_BIN_EXE_wbg");
const PASSPHRASE: &str = "reinstall-regression-fixture";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn command(program: &str, root: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(root)
        .env("XDG_DATA_HOME", root.join("share"))
        .env("TMPDIR", root)
        .env("TEMP", root)
        .env("TMP", root)
        .env_remove("HOME")
        .env_remove("LOCALAPPDATA")
        .env_remove("WBG_DATA_DIR")
        .env("XDG_CONFIG_HOME", root.join("service config"));
    command
}

fn start(program: &str, root: &Path, args: &[&str]) -> Process {
    Process(
        command(program, root)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

fn request(root: &Path, dir: Option<&Path>, args: &[&str]) -> Option<Value> {
    let mut cli = command(CLI, root);
    if let Some(dir) = dir {
        cli.arg("--data-dir").arg(dir);
    }
    let response = cli.args(args).output().unwrap();
    response
        .status
        .success()
        .then(|| serde_json::from_slice(&response.stdout).unwrap())
}

fn status(root: &Path, dir: &Path) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = request(root, Some(dir), &["status"]) {
            return status;
        }
        assert!(Instant::now() < deadline, "local daemon did not start");
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn launchers_can_skip_discovery_with_or_without_saved_reconnect() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let seed_dir = root.join("seed");
    let standby_dir = root.join("standby");
    let _seed = start(
        DAEMON,
        root,
        &["--relay", "--data-dir", seed_dir.to_str().unwrap()],
    );
    let _standby = start(
        DAEMON,
        root,
        &["--relay", "--data-dir", standby_dir.to_str().unwrap()],
    );
    let seed = status(root, &seed_dir);
    let standby = status(root, &standby_dir);
    let seed_spec = seed["relay_peer_spec"].as_str().unwrap();
    let standby_spec = standby["relay_peer_spec"].as_str().unwrap();
    let seed_addr = seed["listen_addr"].as_str().unwrap();
    let standby_addr = standby["listen_addr"].as_str().unwrap();
    let connect = |dir: &Path, spec| {
        request(root, Some(dir), &["peers", "connect", spec, "--relay"]).unwrap()
    };
    connect(&standby_dir, seed_spec);

    let online_dir = root.join("online");
    {
        let _online = start(DAEMON, root, &["--data-dir", online_dir.to_str().unwrap()]);
        status(root, &online_dir);
        let peers = connect(&online_dir, seed_spec);
        assert!(
            peers["peers"]
                .as_array()
                .unwrap()
                .contains(&json!(standby_addr))
        );
    }

    for (launcher, name, extra_args) in [
        (DESKTOP, "desktop", &["--no-open", "--ui-port", "0"][..]),
        (DAEMON, "daemon", &[][..]),
    ] {
        let dir = root.join(name);
        let mut args = vec!["--offline", "--data-dir", dir.to_str().unwrap()];
        args.extend_from_slice(extra_args);
        let client = start(launcher, root, &args);
        let ready = status(root, &dir);
        assert_eq!(ready["relay_connections"]["discovery_enabled"], false);
        assert_eq!(
            ready["relay_connections"]["reconnect_saved_after_unlock"],
            false
        );
        request(
            root,
            Some(&dir),
            &["account", "create", "Relay fixture", PASSPHRASE],
        )
        .unwrap();
        assert_eq!(
            connect(&dir, seed_spec)["peers"],
            json!([seed_addr]),
            "{name}"
        );
        drop(client);

        args[0] = "--no-relay-discovery";
        let _restarted = start(launcher, root, &args);
        let ready = status(root, &dir);
        assert_eq!(ready["peer_count"], 0);
        assert_eq!(ready["relay_connections"]["discovery_enabled"], false);
        assert_eq!(
            ready["relay_connections"]["reconnect_saved_after_unlock"],
            true
        );
        request(root, Some(&dir), &["account", "unlock", PASSPHRASE]).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let ready = status(root, &dir);
            let peers = ready["peers"].as_array().unwrap();
            assert!(
                !peers.contains(&json!(standby_addr)),
                "{name} discovered a standby"
            );
            if peers.contains(&json!(seed_addr)) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{name} did not reconnect to the saved relay"
            );
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            connect(&dir, seed_spec)["peers"],
            json!([seed_addr]),
            "{name}"
        );
        assert!(
            connect(&dir, standby_spec)["peers"]
                .as_array()
                .unwrap()
                .contains(&json!(standby_addr))
        );
    }
}

fn start_browser_launcher(launcher: &mut Command) -> (Process, SocketAddr) {
    let mut process = Process(
        launcher
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut stdout = BufReader::new(process.0.stdout.take().unwrap());
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut line = String::new();
        let _ = stdout.read_line(&mut line);
        let _ = send.send(line);
        let _ = std::io::copy(&mut stdout, &mut std::io::sink());
    });
    let notice = receive.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!notice.contains("(profile: default)"));
    let addr = notice
        .split_whitespace()
        .find_map(|word| word.strip_prefix("http://"))
        .expect("the browser launcher must start")
        .trim_end_matches('/')
        .parse()
        .unwrap();
    (process, addr)
}

fn ui_request(addr: SocketAddr, path: &str, cookie: &str, body: Option<&str>) -> String {
    let timeout = Duration::from_secs(3);
    let mut socket = TcpStream::connect_timeout(&addr, timeout).unwrap();
    socket.set_read_timeout(Some(timeout)).unwrap();
    let method = if body.is_some() { "POST" } else { "GET" };
    let body = body.unwrap_or_default();
    let content_type = if path == "/pair" {
        "application/x-www-form-urlencoded"
    } else {
        "application/json"
    };
    write!(
        socket,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\
         X-Wbg-Ui-Request: 1\r\nCookie: {cookie}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    socket.read_to_string(&mut response).unwrap();
    response
}

fn browser_auth(response: &str) -> String {
    assert!(response.starts_with("HTTP/1.1 200 "));
    let cookie = response
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: "))
        .and_then(|set_cookie| set_cookie.split(';').next())
        .expect("the UI must issue a local browser session");
    let proof = response
        .split_once(r#"name="wbg-origin-proof" content=""#)
        .and_then(|(_, body)| body.split_once('"'))
        .expect("pairing must return a separate browser proof")
        .0;
    assert!(proof.len() == 64 && proof.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(!cookie.contains(proof));
    format!("{cookie}\r\nX-Wbg-Ui-Session: {proof}")
}

fn assert_launcher_needs_selection(launcher: &mut Command, guidance: &str) {
    let mut process = Process(
        launcher
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    let exit = loop {
        if let Some(exit) = process.0.try_wait().unwrap() {
            break exit;
        }
        assert!(
            Instant::now() < deadline,
            "launcher must require a vault choice"
        );
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(exit.code(), Some(2));
    let mut error = String::new();
    process
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut error)
        .unwrap();
    assert!(error.contains(guidance), "{error}");
    let mut stdout = String::new();
    process
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    assert!(
        stdout.is_empty(),
        "launcher must exit before announcing a browser URL"
    );
}

fn assert_headless_needs_selection(root: &Path, launcher: &str, mode: &[&str], guidance: &str) {
    let mut command = command(launcher, root);
    command
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .arg("--offline")
        .args(mode);
    assert_launcher_needs_selection(&mut command, guidance);
}

#[cfg(target_os = "linux")]
fn assert_graphical_needs_selection(root: &Path, guidance: &str) {
    // With no native picker in PATH, unresolved selection must close before UI bind.
    let mut launcher = command(DESKTOP, root);
    launcher
        .env("PATH", root)
        .env("DISPLAY", ":fixture")
        .env_remove("WAYLAND_DISPLAY")
        .args(["--offline", "--ui-port", "0"]);
    assert_launcher_needs_selection(&mut launcher, guidance);
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_picker_rejects_incomplete_folder_and_reopens_moved_remembered_vault() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let archive = root.join("old archive");
    let valid = archive.join("profiles/moved vault");
    let invalid = root.join("incomplete vault");
    let old_default = root.join("prior default");
    drop(wbg_vault::VaultDb::create_new(&old_default, PASSPHRASE.as_bytes()).unwrap());
    assert!(
        command(CLI, root)
            .args(["vault", "remember"])
            .arg(&old_default)
            .status()
            .unwrap()
            .success()
    );
    fs::create_dir(&invalid).unwrap();
    fs::write(invalid.join("vault.db"), b"incomplete fixture").unwrap();
    let broad = root.join("scan cutoff");
    fs::create_dir_all(broad.join("one/two/three/four/five")).unwrap();
    let invalid_in_archive = archive.join("interrupted copy");
    fs::create_dir_all(&invalid_in_archive).unwrap();
    fs::write(invalid_in_archive.join("vault.db"), b"partial copy").unwrap();
    let daemon = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", valid.to_str().unwrap()],
    );
    status(root, &valid);
    let previous = request(
        root,
        Some(&valid),
        &["account", "create", "PickerFixture", PASSPHRASE],
    )
    .unwrap();
    drop(daemon);

    let picker = root.join("zenity");
    fs::write(
        &picker,
        r#"#!/bin/sh
case "$1" in
  --file-selection)
    if [ -f "$WBG_PICKER_ERROR" ]; then
      if { IFS= read -r first; IFS= read -r second; } < "$WBG_PICKER_ERROR"; then
        printf '%s\n' "$WBG_PICKER_ARCHIVE"
      else
        printf '%s/../scan cutoff\n' "$WBG_PICKER_ARCHIVE"
      fi
    else
      printf '%s\n' "$WBG_PICKER_INVALID"
    fi
    ;;
  --error) printf '%s\n' "$2" >> "$WBG_PICKER_ERROR" ;;
  --list)
    if [ "$2" = "--radiolist" ]; then
      printf '%s\n' "$WBG_PICKER_PREFERENCE"
    elif [ -f "$WBG_PICKER_ERROR" ]; then
      printf '%s\n' "$3" > "$WBG_PICKER_ERROR.results"
      printf '0\n'
    else
      printf 'browse\n'
    fi
    ;;
  *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&picker, fs::Permissions::from_mode(0o700)).unwrap();
    let error = root.join("picker-rejected-folder");
    let choose =
        |preference, explicit| start_picker(root, &error, &invalid, &archive, preference, explicit);
    let desktop = choose("once", true);
    assert_eq!(status(root, &valid)["vault_status"], "found");
    assert_eq!(
        fs::read_to_string(&error).unwrap(),
        "--title=Invalid vault files\n--title=Vault search incomplete\n"
    );
    let results = fs::read_to_string(error.with_extension("results")).unwrap();
    assert!(results.contains("Some vault files were incomplete or invalid."));
    assert!(!invalid.join("vault.salt").exists());
    assert!(!invalid.join("daemon-ipc.json").exists());
    assert!(!invalid_in_archive.join("daemon-ipc.json").exists());
    let reopened = request(root, Some(&valid), &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(reopened["account_id"], previous["account_id"]);

    let default_daemon = start(DAEMON, root, &["--offline"]);
    assert_eq!(status(root, &old_default)["vault_status"], "found");
    drop(default_daemon);

    request(root, Some(&valid), &["account", "lock"]).unwrap();
    for name in ["vault.db", "vault.salt"] {
        fs::rename(valid.join(name), root.join(name)).unwrap();
    }
    assert_eq!(status(root, &valid)["vault_status"], "invalid");
    assert!(
        request(
            root,
            Some(&valid),
            &["account", "create", "Other", PASSPHRASE]
        )
        .is_none()
    );
    for name in ["vault.db", "vault.salt"] {
        assert!(!valid.join(name).exists());
        fs::rename(root.join(name), valid.join(name)).unwrap();
    }
    drop(desktop);
    fs::remove_file(&error).unwrap();

    let desktop = choose("remember", true);
    assert_eq!(status(root, &valid)["vault_status"], "found");
    drop(desktop);
    let restart = start(DESKTOP, root, &["--offline", "--no-open", "--ui-port", "0"]);
    assert_eq!(status(root, &valid)["vault_status"], "found");
    let reopened = request(root, None, &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(reopened["account_id"], previous["account_id"]);
    drop(restart);

    let relocated = archive.join("profiles/relocated vault");
    fs::rename(&valid, &relocated).unwrap();
    fs::remove_file(&error).unwrap();
    let _desktop = choose("remember", false);
    assert_eq!(status(root, &relocated)["vault_status"], "found");
    let reopened = request(root, None, &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(reopened["account_id"], previous["account_id"]);
    assert!(!valid.exists());
    assert!(!root.join("share/wobbegong-secure/vault.db").exists());
}

#[cfg(target_os = "linux")]
fn start_picker(
    root: &Path,
    error: &Path,
    invalid: &Path,
    archive: &Path,
    choice: &str,
    explicit: bool,
) -> Process {
    Process(
        command(DESKTOP, root)
            .env("PATH", root)
            .env("DISPLAY", ":fixture")
            .env_remove("WAYLAND_DISPLAY")
            .env("WBG_PICKER_ERROR", error)
            .env("WBG_PICKER_INVALID", invalid)
            .env("WBG_PICKER_ARCHIVE", archive)
            .env("WBG_PICKER_PREFERENCE", choice)
            .args(["--offline", "--ui-port", "0"])
            .args(explicit.then_some("--choose-vault"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn desktop_startup_offers_vault_search_and_respects_an_explicit_folder() {
    use std::os::unix::fs::PermissionsExt;

    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let archive = root.join("old install");
    let vault = archive.join("profiles/moved vault");
    let default = root.join("share/wobbegong-secure");
    let daemon = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", vault.to_str().unwrap()],
    );
    status(root, &vault);
    let original = request(
        root,
        Some(&vault),
        &["account", "create", "Startup fixture", PASSPHRASE],
    )
    .unwrap();
    drop(daemon);

    let picker = root.join("zenity");
    fs::write(
        &picker,
        r#"#!/bin/sh
case "$1:$3" in
  "--list:--title=Find your Wobbegong vault")
    printf '%s\n' "$4" >> "$WBG_STARTUP_PROMPTS"
    printf '%s\n' "$WBG_STARTUP_CHOICE"
    ;;
  --file-selection:*) printf '%s\n' "$WBG_STARTUP_ARCHIVE" ;;
  "--list:--title=Open the selected vault") printf 'once\n' ;;
  --list:*) printf '0\n' ;;
  *) exit 2 ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&picker, fs::Permissions::from_mode(0o700)).unwrap();
    let prompts = root.join("startup-prompts");
    let start_desktop = |choice, selection: &[&str]| {
        Process(
            command(DESKTOP, root)
                .env("PATH", root)
                .env("DISPLAY", ":fixture")
                .env_remove("WAYLAND_DISPLAY")
                .env("WBG_STARTUP_CHOICE", choice)
                .env("WBG_STARTUP_ARCHIVE", &archive)
                .env("WBG_STARTUP_PROMPTS", &prompts)
                .args(["--offline", "--ui-port", "0"])
                .args(selection)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };

    let desktop = start_desktop("login", &[]);
    let running = status(root, &default);
    assert_eq!(running["vault_status"], "missing");
    assert_eq!(running["build_version"], wbg_daemon::BUILD_VERSION);
    assert_eq!(
        running["build_source_commit"].as_str(),
        option_env!("WBG_BUILD_SOURCE_COMMIT")
    );
    for (program, name) in [(DESKTOP, "wobbegong"), (DAEMON, "wbgd"), (CLI, "wbg")] {
        let response = command(program, root).arg("--version").output().unwrap();
        assert!(response.status.success());
        assert_eq!(
            String::from_utf8(response.stdout).unwrap().trim(),
            format!("{name} {}", wbg_daemon::build_version_label())
        );
    }
    assert!(!default.join("vault.db").exists());
    drop(desktop);
    let missing_prompt = fs::read_to_string(&prompts).unwrap();
    assert!(missing_prompt.contains("did not find a vault"));
    assert_eq!(missing_prompt.lines().count(), 1);

    let invalid = default.join("vault.db");
    fs::write(&invalid, b"incomplete vault fixture").unwrap();
    let desktop = start_desktop("find", &[]);
    assert_eq!(status(root, &vault)["vault_status"], "found");
    let reopened = request(root, Some(&vault), &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(reopened["account_id"], original["account_id"]);
    assert_eq!(fs::read(&invalid).unwrap(), b"incomplete vault fixture");
    assert!(!default.join("vault.salt").exists());
    drop(desktop);
    let both_prompts = fs::read_to_string(&prompts).unwrap();
    assert!(both_prompts.contains("incomplete or invalid"));
    assert_eq!(both_prompts.lines().count(), 2);

    let _desktop = start_desktop("find", &["--data-dir", default.to_str().unwrap()]);
    assert_eq!(status(root, &default)["vault_status"], "invalid");
    assert_eq!(fs::read_to_string(&prompts).unwrap(), both_prompts);
}

#[test]
fn explicit_folder_search_lists_nested_vaults_without_opening_them() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let search = root.join("old archive");
    let valid = search.join("instance/profiles/existing account");
    let incomplete = search.join("interrupted copy");
    fs::create_dir_all(&incomplete).unwrap();
    fs::write(incomplete.join("vault.db"), b"incomplete file").unwrap();
    drop(wbg_vault::VaultDb::create_new(&valid, PASSPHRASE.as_bytes()).unwrap());
    let original = fs::read(valid.join("vault.db")).unwrap();

    #[cfg(unix)]
    {
        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::copy(valid.join("vault.db"), outside.join("vault.db")).unwrap();
        fs::copy(valid.join("vault.salt"), outside.join("vault.salt")).unwrap();
        std::os::unix::fs::symlink(outside, search.join("linked folder")).unwrap();
    }

    let scan = || request(root, None, &["vault", "list", "--under", "old archive"]).unwrap();
    let complete = scan();
    assert_eq!(complete["scan_complete"], true);
    assert_eq!(
        complete["vaults"],
        json!([
            {"data_dir": valid, "vault_status": "found"},
            {"data_dir": incomplete, "vault_status": "invalid"},
        ])
    );
    let deeper = search.join("one/two/three/four/five");
    fs::create_dir_all(&deeper).unwrap();
    fs::copy(valid.join("vault.db"), deeper.join("vault.db")).unwrap();
    fs::copy(valid.join("vault.salt"), deeper.join("vault.salt")).unwrap();
    let partial = scan();
    assert_eq!(partial["scan_complete"], false);
    assert_eq!(partial["vaults"], complete["vaults"]);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink};

        let snapshot = search.join("snapshot");
        fs::DirBuilder::new().mode(0o700).create(&snapshot).unwrap();
        let marker = snapshot.join("snapshot.salt");
        fs::copy(valid.join("vault.salt"), &marker).unwrap();
        let listing = || request(root, Some(&snapshot), &["vault", "list"]).unwrap();
        assert_eq!(listing()["vaults"][0]["vault_status"], "invalid");
        fs::copy(valid.join("vault.db"), snapshot.join("vault.db")).unwrap();
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o400)
            .open(snapshot.join("daemon.lock"))
            .unwrap();
        let found = scan();
        let item = &found["vaults"][2];
        assert_eq!(item["data_dir"], json!(snapshot));
        assert_eq!(item["vault_status"], "snapshot");
        assert!(
            item["guidance"]
                .as_str()
                .unwrap()
                .contains("wbg vault verify")
        );
        assert_eq!(&listing()["vaults"][0], item);
        assert_eq!(
            wbg_vault::VaultDb::inspect_files(&snapshot),
            wbg_vault::VaultFiles::Invalid
        );

        fs::copy(&marker, snapshot.join("vault.salt")).unwrap();
        assert_eq!(listing()["vaults"][0]["vault_status"], "invalid");
        fs::remove_file(snapshot.join("vault.salt")).unwrap();
        fs::remove_file(&marker).unwrap();
        symlink(valid.join("vault.salt"), &marker).unwrap();
        assert_eq!(listing()["vaults"][0]["vault_status"], "invalid");
    }
    assert_eq!(fs::read(valid.join("vault.db")).unwrap(), original);
    assert!(!valid.join("daemon-ipc.json").exists());
    assert!(!incomplete.join("vault.salt").exists());
    assert!(request(root, None, &["vault", "list", "--under", "missing"]).is_none());
    assert!(
        request(root, None, &["vault", "list"]).unwrap()["vaults"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn headless_service_and_control_cli_use_the_same_existing_vault() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let selected = root.join("moved vault 100%");
    let other = root.join("unwanted default vault");
    let old = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", selected.to_str().unwrap()],
    );
    status(root, &selected);
    let original = request(
        root,
        Some(&selected),
        &["account", "create", "ServiceFixture", PASSPHRASE],
    )
    .unwrap();
    let without_browser = command(CLI, root)
        .arg("--data-dir")
        .arg(&selected)
        .args(["ui", "url"])
        .output()
        .unwrap();
    assert_eq!(without_browser.status.code(), Some(2));
    assert!(without_browser.stdout.is_empty());
    assert!(String::from_utf8_lossy(&without_browser.stderr).contains("headless mode"));
    drop(old);
    let discovered = command(CLI, root)
        .env("WBG_DATA_DIR", "moved vault 100%")
        .args(["vault", "list", "--selected"])
        .output()
        .unwrap();
    assert!(discovered.status.success());
    let discovered: Value = serde_json::from_slice(&discovered.stdout).unwrap();
    let vault = &discovered["vaults"][0];
    assert_eq!(vault["data_dir"], selected.to_str().unwrap());
    assert_eq!(vault["vault_status"], "found");
    let selector = root.join("service config/wobbegong/headless-vault.path");
    fs::create_dir_all(selector.parent().unwrap()).unwrap();
    fs::write(&selector, vault["data_dir"].as_str().unwrap()).unwrap();

    #[cfg(unix)]
    {
        let original_selector = selector.with_extension("original");
        fs::rename(&selector, &original_selector).unwrap();
        std::os::unix::fs::symlink(&original_selector, &selector).unwrap();
        assert!(request(root, None, &["--service-vault", "vault", "list"]).is_none());
        fs::remove_file(&selector).unwrap();
        fs::rename(original_selector, &selector).unwrap();
    }

    let mut launch = command(DESKTOP, root);
    launch
        .env("WBG_DATA_DIR", &other)
        .args([
            "--offline",
            "--headless",
            "--ui-port",
            "0",
            "--service-vault-file",
        ])
        .arg(&selector);
    let (service, addr) = start_browser_launcher(&mut launch);
    let code = command(CLI, root)
        .args(["--service-vault", "ui", "access-code"])
        .output()
        .unwrap();
    assert!(code.status.success());
    let code = String::from_utf8(code.stdout).unwrap();
    for (args, expected) in [
        (vec!["url"], format!("http://{addr}/\n")),
        (vec!["url", "--port"], format!("{}\n", addr.port())),
    ] {
        let response = command(CLI, root)
            .args(["--service-vault", "ui"])
            .args(args)
            .output()
            .unwrap();
        assert!(response.status.success());
        assert_eq!(response.stdout, expected.as_bytes());
    }
    let pairing = ui_request(addr, "/pair", "", Some(&format!("code={}", code.trim())));
    let auth = browser_auth(&pairing);
    assert!(ui_request(addr, "/api/v1/status", &auth, None).starts_with("HTTP/1.1 200 "));
    let account = request(
        root,
        None,
        &["--service-vault", "account", "unlock", PASSPHRASE],
    )
    .unwrap();
    assert_eq!(account["account_id"], original["account_id"]);
    assert!(!other.exists());

    request(root, None, &["--service-vault", "account", "lock"]).unwrap();
    let parked = root.join("parked vault files");
    fs::create_dir(&parked).unwrap();
    let vault_files = ["vault.db", "vault.salt"];
    for name in vault_files {
        fs::rename(selected.join(name), parked.join(name)).unwrap();
    }
    assert_eq!(status(root, &selected)["vault_status"], "invalid");
    assert!(
        request(
            root,
            Some(&selected),
            &["account", "create", "WrongVault", PASSPHRASE],
        )
        .is_none()
    );
    for name in vault_files {
        assert!(!selected.join(name).exists());
        fs::rename(parked.join(name), selected.join(name)).unwrap();
    }
    assert_eq!(status(root, &selected)["vault_status"], "found");
    let restored = request(
        root,
        None,
        &["--service-vault", "account", "unlock", PASSPHRASE],
    )
    .unwrap();
    assert_eq!(restored["account_id"], original["account_id"]);
    drop(service);
    fs::rename(&selected, root.join("vault disconnected")).unwrap();

    let refused = launch.stderr(Stdio::piped()).output().unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(refused.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("selected service vault is unavailable")
    );
    assert!(request(root, None, &["--service-vault", "status"]).is_none());
    assert!(!selected.exists());
    assert!(!other.exists());
}

#[test]
fn reinstall_finds_existing_vault_and_distinguishes_invalid_files() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let prior = root.join("share/wobbegong-secure");
    let desktop_default = root.join("share/wobbegong");
    let parked = root.join("parked");
    fs::create_dir(&parked).unwrap();
    let check_unavailable_vault = |dir: &Path| {
        let files = ["vault.db", "vault.salt"];
        for name in files {
            fs::rename(dir.join(name), parked.join(name)).unwrap();
        }
        assert!(
            request(
                root,
                Some(dir),
                &["account", "create", "Wrong vault", PASSPHRASE],
            )
            .is_none()
        );
        assert_eq!(status(root, dir)["vault_status"], "invalid");
        for name in files {
            assert!(!dir.join(name).exists());
            fs::rename(parked.join(name), dir.join(name)).unwrap();
        }
        assert_eq!(status(root, dir)["vault_status"], "found");
    };
    let old = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", prior.to_str().unwrap()],
    );
    assert_eq!(status(root, &prior)["vault_status"], "missing");
    assert!(request(root, Some(&prior), &["account", "unlock", PASSPHRASE]).is_none());
    assert!(!prior.join("vault.db").exists());
    let account = request(
        root,
        Some(&prior),
        &["account", "create", "Fixture", PASSPHRASE],
    )
    .expect("create existing account fixture");
    request(root, Some(&prior), &["account", "lock"]).unwrap();
    check_unavailable_vault(&prior);
    drop(old);

    let desktop = start(DESKTOP, root, &["--offline", "--no-open", "--ui-port", "0"]);
    let deadline = Instant::now() + Duration::from_secs(5);
    let discovered = loop {
        if let Some(reply) = request(root, Some(&prior), &["status"])
            .or_else(|| request(root, Some(&desktop_default), &["status"]))
        {
            break reply;
        }
        assert!(Instant::now() < deadline, "desktop daemon did not start");
        thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(
        discovered["vault_exists"], true,
        "reinstall missed the existing vault"
    );
    assert_eq!(discovered["vault_status"], "found");
    assert_eq!(discovered["unlocked"], false);
    check_unavailable_vault(&prior);
    let unlocked = request(root, None, &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(unlocked["account_id"], account["account_id"]);
    drop(desktop);

    fs::rename(&prior, &desktop_default).unwrap();
    let legacy_desktop = start(DESKTOP, root, &["--offline", "--no-open", "--ui-port", "0"]);
    assert_eq!(status(root, &desktop_default)["vault_status"], "found");
    let unlocked = request(root, None, &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(unlocked["account_id"], account["account_id"]);
    assert!(!prior.exists());
    drop(legacy_desktop);

    let invalid = root.join("invalid");
    fs::create_dir(&invalid).unwrap();
    let mut truncated = fs::read(desktop_default.join("vault.db")).unwrap();
    truncated.pop().unwrap();
    fs::write(invalid.join("vault.db"), &truncated).unwrap();
    let salt = fs::read(desktop_default.join("vault.salt")).unwrap();
    fs::write(invalid.join("vault.salt"), &salt).unwrap();
    let invalid_desktop = start(
        DESKTOP,
        root,
        &[
            "--offline",
            "--no-open",
            "--ui-port",
            "0",
            "--data-dir",
            invalid.to_str().unwrap(),
        ],
    );
    let found = status(root, &invalid);
    assert_eq!(found["vault_status"], "invalid");
    assert_eq!(found["vault_exists"], false);
    assert!(request(root, Some(&invalid), &["account", "unlock", PASSPHRASE]).is_none());
    assert!(
        request(
            root,
            Some(&invalid),
            &["account", "create", "Fixture", PASSPHRASE]
        )
        .is_none()
    );
    assert_eq!(fs::read(invalid.join("vault.db")).unwrap(), truncated);
    assert_eq!(fs::read(invalid.join("vault.salt")).unwrap(), salt);
    drop(invalid_desktop);

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let linked = root.join("linked files");
        fs::create_dir(&linked).unwrap();
        let original_db = desktop_default.join("vault.db");
        let original_salt = desktop_default.join("vault.salt");
        let linked_db = linked.join("vault.db");
        let linked_salt = linked.join("vault.salt");
        symlink(&original_db, &linked_db).unwrap();
        fs::copy(&original_salt, &linked_salt).unwrap();
        let linked_daemon = start(
            DAEMON,
            root,
            &["--offline", "--data-dir", linked.to_str().unwrap()],
        );
        let assert_invalid_linked_vault = || {
            let found = status(root, &linked);
            assert_eq!(found["vault_status"], "invalid");
            assert_eq!(found["vault_exists"], false);
            assert!(request(root, Some(&linked), &["account", "unlock", PASSPHRASE]).is_none());
        };
        assert_invalid_linked_vault();
        fs::remove_file(&linked_db).unwrap();
        fs::copy(&original_db, &linked_db).unwrap();
        fs::remove_file(&linked_salt).unwrap();
        symlink(&original_salt, &linked_salt).unwrap();
        assert_invalid_linked_vault();
        fs::remove_file(&linked_salt).unwrap();
        fs::copy(&original_salt, &linked_salt).unwrap();
        fs::remove_file(&linked_db).unwrap();
        fs::hard_link(&original_db, &linked_db).unwrap();
        assert_invalid_linked_vault();
        fs::remove_file(&linked_db).unwrap();
        drop(linked_daemon);

        let linked_folder = root.join("linked folder");
        symlink(&desktop_default, &linked_folder).unwrap();
        let folder_daemon = start(
            DAEMON,
            root,
            &["--offline", "--data-dir", linked_folder.to_str().unwrap()],
        );
        assert_eq!(status(root, &linked_folder)["vault_status"], "found");
        let reopened = request(
            root,
            Some(&linked_folder),
            &["account", "unlock", PASSPHRASE],
        )
        .unwrap();
        assert_eq!(reopened["account_id"], account["account_id"]);
        drop(folder_daemon);
    }

    let second = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", prior.to_str().unwrap()],
    );
    status(root, &prior);
    request(
        root,
        Some(&prior),
        &["account", "create", "SecondFixture", PASSPHRASE],
    )
    .expect("create second vault");
    let legacy = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", desktop_default.to_str().unwrap()],
    );
    status(root, &desktop_default);
    request(
        root,
        Some(&desktop_default),
        &["account", "unlock", PASSPHRASE],
    )
    .expect("unlock legacy vault explicitly");
    let ambiguous = command(CLI, root)
        .args(["account", "lock"])
        .output()
        .unwrap();
    assert_eq!(ambiguous.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("multiple local vaults"));
    assert_eq!(status(root, &prior)["unlocked"], true);
    assert_eq!(status(root, &desktop_default)["unlocked"], true);
    assert!(
        command(CLI, root)
            .arg("--help")
            .output()
            .unwrap()
            .status
            .success()
    );
    let before = fs::read(prior.join("daemon-ipc.json")).unwrap();
    let guidance = "--profile NAME or --data-dir";
    assert_headless_needs_selection(root, DAEMON, &[], guidance);
    assert_headless_needs_selection(root, DESKTOP, &["--no-open", "--ui-port", "0"], guidance);
    assert_headless_needs_selection(root, DESKTOP, &["--headless", "--ui-port", "0"], guidance);
    #[cfg(target_os = "linux")]
    assert_headless_needs_selection(root, DESKTOP, &["--ui-port", "0"], guidance);
    #[cfg(target_os = "linux")]
    assert_graphical_needs_selection(root, guidance);
    assert!(
        fs::read(prior.join("daemon-ipc.json")).unwrap() == before,
        "failed selection changed the running vault's IPC descriptor"
    );
    assert_eq!(status(root, &prior)["unlocked"], true);
    drop(legacy);
    drop(second);
}

#[test]
fn remembered_vault_reopens_and_unavailable_selection_fails_closed() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let prior = root.join("original vault outside the standard roots");
    let default_dir = root.join("share/wobbegong-secure");
    let run_vault_command = |args: &[&str]| command(CLI, root).args(args).output().unwrap();
    let remember = |path: &Path| run_vault_command(&["vault", "remember", path.to_str().unwrap()]);
    assert!(!remember(&prior).status.success());

    let original = start(DAEMON, root, &["--data-dir", prior.to_str().unwrap()]);
    status(root, &prior);
    let account = request(
        root,
        Some(&prior),
        &["account", "create", "Fixture", PASSPHRASE],
    )
    .unwrap();
    drop(original);
    assert!(remember(&prior).status.success());

    let desktop = start(DESKTOP, root, &["--offline", "--no-open", "--ui-port", "0"]);
    assert_eq!(status(root, &prior)["vault_status"], "found");
    let unlock = request(root, None, &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(unlock["account_id"], account["account_id"]);
    drop(desktop);

    let moved = root.join("relocated vault");
    fs::rename(&prior, &moved).unwrap();
    let guidance = "the remembered vault is unavailable";
    assert_headless_needs_selection(root, DAEMON, &[], guidance);
    assert_headless_needs_selection(root, DESKTOP, &["--no-open", "--ui-port", "0"], guidance);
    #[cfg(target_os = "linux")]
    assert_graphical_needs_selection(root, guidance);
    let refused = run_vault_command(&["status"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains(guidance));
    assert!(!prior.exists());
    assert!(!default_dir.exists());

    let daemon = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", moved.to_str().unwrap()],
    );
    assert_eq!(status(root, &moved)["vault_status"], "found");
    drop(daemon);
    assert!(remember(&moved).status.success());
    let daemon = start(DAEMON, root, &["--offline"]);
    assert_eq!(status(root, &moved)["vault_status"], "found");
    let unlock = request(root, None, &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(unlock["account_id"], account["account_id"]);
    drop(daemon);

    assert!(run_vault_command(&["vault", "forget"]).status.success());
    let fresh = start(DAEMON, root, &["--offline"]);
    assert_eq!(status(root, &default_dir)["vault_status"], "missing");
    assert!(moved.join("vault.db").is_file());
    drop(fresh);
}

#[test]
fn named_vault_uses_the_same_account_in_desktop_headless_and_cli() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let app_dir = root.join("share/wobbegong-secure");
    let profile_dir = app_dir.join("profiles/field-notes");
    let path = app_dir.to_str().unwrap();
    let data_flag = format!("--data-dir={path}");
    for selectors in [
        ["--profile", "field-notes", data_flag.as_str()],
        ["--data-dir", path, "--profile=other"],
        ["--profile=other", "--profile", "field-notes"],
        [data_flag.as_str(), "--data-dir", path],
    ] {
        for launcher in [DESKTOP, DAEMON, CLI] {
            let mut launch = command(launcher, root);
            launch.args(selectors);
            match launcher {
                CLI => launch.arg("status"),
                DESKTOP => launch.args(["--offline", "--no-open"]),
                _ => launch.arg("--offline"),
            };
            assert_launcher_needs_selection(&mut launch, "Choose one vault");
        }
    }
    assert!(!app_dir.exists());
    for group in ["dm", "channel"] {
        assert_launcher_needs_selection(
            command(CLI, root).args([group, "send", "fixture", &data_flag]),
            "Use --body",
        );
    }
    #[cfg(target_os = "linux")]
    {
        assert_headless_needs_selection(
            root,
            DESKTOP,
            &["--profile=field-notes", "--existing-profile"],
            "No vault found",
        );
        assert!(!profile_dir.exists());
        fs::create_dir_all(&profile_dir).unwrap();
        let leftover = profile_dir.join("leftover");
        fs::write(&leftover, b"unrelated state").unwrap();
        assert_headless_needs_selection(
            root,
            DESKTOP,
            &["--profile=field-notes", "--new-profile"],
            "not empty",
        );
        assert_eq!(fs::read(&leftover).unwrap(), b"unrelated state");
        let partial = profile_dir.join("vault.db");
        fs::rename(leftover, &partial).unwrap();
        assert_headless_needs_selection(
            root,
            DESKTOP,
            &["--profile=field-notes", "--new-profile"],
            "incomplete",
        );
        assert_eq!(fs::read(&partial).unwrap(), b"unrelated state");
        fs::remove_file(partial).unwrap();
    }
    let desktop = start(
        DESKTOP,
        root,
        &[
            "--offline",
            "--no-open",
            "--ui-port",
            "0",
            "--profile",
            "Field-Notes",
            #[cfg(target_os = "linux")]
            "--new-profile",
        ],
    );
    assert_eq!(status(root, &profile_dir)["vault_status"], "missing");
    let account = request(
        root,
        None,
        &[
            "--profile",
            "FIELD-NOTES",
            "account",
            "create",
            "Fixture",
            PASSPHRASE,
        ],
    )
    .expect("create the named vault through the desktop");
    let selected = command(CLI, root)
        .env("WBG_DATA_DIR", &app_dir)
        .args(["--profile=Field-Notes", "status"])
        .output()
        .unwrap();
    assert!(selected.status.success());
    let selected: Value = serde_json::from_slice(&selected.stdout).unwrap();
    assert_eq!(selected["account"]["account_id"], account["account_id"]);
    assert_launcher_needs_selection(
        command(CLI, root)
            .args(["--profile=other", "account", "lock", "--data-dir"])
            .arg(&profile_dir),
        "Choose one vault",
    );
    assert_eq!(status(root, &profile_dir)["unlocked"], true);
    #[cfg(target_os = "linux")]
    assert_headless_needs_selection(
        root,
        DESKTOP,
        &["--profile=field-notes", "--new-profile"],
        "already exists",
    );
    drop(desktop);

    let incomplete = b"partial copy of the default vault";
    fs::write(app_dir.join("vault.db"), incomplete).unwrap();
    let invalid = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", app_dir.to_str().unwrap()],
    );
    assert_eq!(status(root, &app_dir)["vault_status"], "invalid");
    assert!(request(root, Some(&app_dir), &["account", "unlock", PASSPHRASE]).is_none());
    drop(invalid);

    let (reopened_desktop, _) = start_browser_launcher(command(DESKTOP, root).args([
        "--offline",
        "--no-open",
        "--ui-port",
        "0",
    ]));
    let locked = status(root, &profile_dir);
    assert_eq!(locked["vault_status"], "found");
    assert_eq!(locked["unlocked"], false);
    let unlocked = request(root, None, &["account", "unlock", PASSPHRASE])
        .expect("find and unlock the sole named vault without launcher or CLI flags");
    assert_eq!(unlocked["account_id"], account["account_id"]);
    drop(reopened_desktop);

    let headless = start(DAEMON, root, &["--offline"]);
    let locked = status(root, &profile_dir);
    assert_eq!(locked["vault_status"], "found");
    assert_eq!(locked["unlocked"], false);
    let unlocked = request(
        root,
        None,
        &["--profile=Field-Notes", "account", "unlock", PASSPHRASE],
    )
    .expect("unlock the same profile through the standalone daemon");
    assert_eq!(unlocked["account_id"], account["account_id"]);
    assert_eq!(fs::read(app_dir.join("vault.db")).unwrap(), incomplete);
    assert!(!app_dir.join("vault.salt").exists());
    drop(headless);

    let other_dir = app_dir.join("profiles/other");
    let other_daemon = start(DAEMON, root, &["--offline", "--profile", "other"]);
    assert_eq!(status(root, &other_dir)["vault_status"], "missing");
    let other = request(
        root,
        None,
        &[
            "--profile",
            "other",
            "account",
            "create",
            "Other",
            PASSPHRASE,
        ],
    )
    .expect("create a second named vault");
    drop(other_daemon);

    #[cfg(target_os = "linux")]
    {
        // Give the second stopped account the same name under a different
        // search root. Neither account should win or be overwritten.
        let home = root.join("other-home");
        let duplicate = home.join(".local/share/wobbegong/profiles/field-notes");
        fs::create_dir_all(duplicate.parent().unwrap()).unwrap();
        fs::rename(&other_dir, &duplicate).unwrap();
        assert_launcher_needs_selection(
            command(DESKTOP, root).env("HOME", home).args([
                "--offline",
                "--no-open",
                "--profile=field-notes",
                "--existing-profile",
            ]),
            "multiple local vaults",
        );
        fs::rename(duplicate, &other_dir).unwrap();
    }

    let inventory = request(root, None, &["vault", "list"]).expect("list without a daemon");
    assert_eq!(
        inventory["vaults"],
        serde_json::json!([
            {"data_dir": app_dir, "vault_status": "invalid"},
            {"data_dir": profile_dir, "vault_status": "found"},
            {"data_dir": other_dir, "vault_status": "found"},
        ])
    );
    let filtered = request(root, None, &["--profile", "FIELD-NOTES", "vault", "list"]).unwrap();
    assert_eq!(
        filtered["vaults"],
        serde_json::json!([{"data_dir": profile_dir, "vault_status": "found"}])
    );
    let uncreated = root.join("uncreated-vault");
    let missing = request(root, Some(&uncreated), &["vault", "list"]).unwrap();
    assert_eq!(
        missing["vaults"],
        serde_json::json!([{"data_dir": uncreated, "vault_status": "missing"}])
    );
    assert!(!uncreated.exists());

    #[cfg(target_os = "linux")]
    assert_graphical_needs_selection(root, "--profile NAME or --data-dir");
    let cli = command(CLI, root).arg("status").output().unwrap();
    assert_eq!(cli.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli.stderr).contains("wbg vault list"));
    assert!(String::from_utf8_lossy(&cli.stderr).contains("--profile NAME or --data-dir"));
    assert_eq!(fs::read(app_dir.join("vault.db")).unwrap(), incomplete);

    let (headless_browser, addr) = start_browser_launcher(command(DESKTOP, root).args([
        "--offline",
        "--headless",
        "--ui-port",
        "0",
        "--profile",
        "Field-Notes",
        #[cfg(target_os = "linux")]
        "--existing-profile",
    ]));
    let index = ui_request(addr, "/", "", None);
    assert!(index.contains("Connect this browser"));
    assert!(!index.contains("Set-Cookie:"));
    assert!(ui_request(addr, "/api/v1/status", "", None).starts_with("HTTP/1.1 401 "));

    let owner_ui = |action| {
        command(CLI, root)
            .args(["--profile", "Field-Notes", "ui", action])
            .output()
            .unwrap()
    };
    let issued = owner_ui("access-code");
    assert!(issued.status.success());
    let code = String::from_utf8(issued.stdout).unwrap();
    let pairing = ui_request(addr, "/pair", "", Some(&format!("code={}", code.trim())));
    let auth = browser_auth(&pairing);
    let unlocked = request(root, Some(&profile_dir), &["account", "unlock", PASSPHRASE]).unwrap();
    assert_eq!(unlocked["account_id"], account["account_id"]);
    let browser_status = ui_request(addr, "/api/v1/status", &auth, None);
    let (_, body) = browser_status.split_once("\r\n\r\n").unwrap();
    let browser: Value = serde_json::from_str(body).unwrap();
    assert_eq!(browser["account"]["account_id"], account["account_id"]);
    let unused = owner_ui("access-code");
    assert!(unused.status.success());
    let cancelled = owner_ui("cancel-code");
    assert!(cancelled.status.success());
    assert_eq!(cancelled.stdout, b"Unused browser access code cancelled.\n");
    let unused = String::from_utf8(unused.stdout).unwrap();
    let blocked = ui_request(addr, "/pair", "", Some(&format!("code={}", unused.trim())));
    assert!(blocked.starts_with("HTTP/1.1 403 "));
    assert!(ui_request(addr, "/api/v1/status", &auth, None).starts_with("HTTP/1.1 200 "));
    drop(headless_browser);

    let legacy_default = root.join("share/wobbegong");
    fs::rename(other_dir, &legacy_default).unwrap();
    let default = start(DAEMON, root, &["--offline"]);
    assert_eq!(status(root, &legacy_default)["vault_status"], "found");
    let unlocked = request(root, None, &["account", "unlock", PASSPHRASE])
        .expect("default vault takes precedence when a named vault also exists");
    assert_eq!(unlocked["account_id"], other["account_id"]);
    drop(default);

    let old_local = root.join(".wobbegong-data");
    fs::rename(legacy_default, &old_local).unwrap();
    let inventory = request(root, None, &["vault", "list"]).unwrap();
    assert!(inventory["vaults"].as_array().unwrap().contains(&json!({
        "data_dir": old_local, "vault_status": "found",
    })));
    let old_descriptor = old_local.join("daemon-ipc.json");
    let before = fs::read(&old_descriptor).unwrap();
    let discovered = start(DAEMON, root, &["--offline"]);
    assert_eq!(status(root, &profile_dir)["vault_status"], "found");
    assert_eq!(fs::read(old_descriptor).unwrap(), before);
    drop(discovered);

    let _selected = start(
        DAEMON,
        root,
        &["--offline", "--data-dir", old_local.to_str().unwrap()],
    );
    status(root, &old_local);
    let unlocked = request(root, Some(&old_local), &["account", "unlock", PASSPHRASE])
        .expect("reopen the original vault found in the old working directory");
    assert_eq!(unlocked["account_id"], other["account_id"]);
}
