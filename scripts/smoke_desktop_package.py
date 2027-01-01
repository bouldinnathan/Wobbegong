#!/usr/bin/env python3
"""Run a Linux or Windows package built from the expected Wobbegong commit."""

import argparse
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import subprocess
import tempfile
import time

from linux_runtime_report import collect_linux_runtime
from package_manifest import describe_artifact
from package_sbom import sbom_path


def verify_build_profile(path, commit):
    manifest = json.loads(path.read_text(encoding="utf-8"))
    machine = platform.machine().lower()
    architecture = "x86_64" if machine == "amd64" else machine
    if (manifest["source_commit"] != commit or manifest["architecture"] != architecture
            or manifest["experimental_remote"] is not False):
        raise ValueError("Package source, architecture, or transport profile differs from the expected build")
    pinned_remote = manifest.get("pinned_remote_relays")
    if pinned_remote is not None and not isinstance(pinned_remote, bool):
        raise ValueError("Package has an invalid pinned_remote_relays flag")

    windows = platform.system() == "Windows"
    if windows != (manifest.get("rust_target") == "x86_64-pc-windows-gnullvm"):
        raise ValueError("Package does not match the host OS")
    stamped = manifest.get("embedded_source_commit", False)
    if not isinstance(stamped, bool):
        raise ValueError("Package has an invalid embedded source commit flag")
    return commit if stamped else None


def verify_package(package, commit):
    embedded_commit = verify_build_profile(package / "build.json", commit)
    windows = platform.system() == "Windows"
    suffix = ".exe" if windows else ""
    binaries = {name: package / f"bin/{name}{suffix}" for name in ("wobbegong", "wbgd", "wbg")}
    expected = {path.relative_to(package).as_posix() for path in binaries.values()}
    if windows:
        expected.add("bin/libunwind.dll")
    for line in (package / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        digest, name = line.split("  ", 1)
        if name not in expected:
            raise ValueError("Package contains an unexpected or duplicate payload checksum")
        with (package / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Payload checksum mismatch for {name}")
        expected.remove(name)
    if expected:
        raise ValueError("Package is missing required payload checksums")
    notices = package / "THIRD_PARTY_NOTICES.txt"
    if notices.is_symlink() or not notices.is_file() or not notices.read_text(encoding="utf-8").strip():
        raise ValueError("Package is missing THIRD_PARTY_NOTICES.txt")
    return binaries, embedded_commit


def extract_native_package(package, payload, commit):
    if package.name.endswith(".deb"):
        command = ["dpkg-deb", "--extract", package, payload]
    elif package.name.endswith(".pkg.tar.zst"):
        command = ["bsdtar", "-xf", package, "-C", payload]
    else:
        raise ValueError("Choose a Debian .deb or Arch .pkg.tar.zst package")

    inventory = json.loads(sbom_path(package).read_text(encoding="utf-8"))
    metadata = inventory["metadata"]
    artifact = metadata["component"]
    checksum = {"alg": "SHA-256", "content": describe_artifact(package)["sha256"]}
    if (artifact["name"] != package.name or checksum not in artifact["hashes"]
            or {"name": "wobbegong:source-commit", "value": commit} not in metadata["properties"]):
        raise ValueError("Native package or source commit differs from the associated SBOM")
    subprocess.run(command, timeout=30, check=True)

    usr = payload / "usr"
    embedded_commit = verify_build_profile(usr / "share/doc/wobbegong-secure-private/build.json", commit)
    for name in ("share/applications/org.wobbegong.WobbegongSecureTest.desktop",
                 "lib/systemd/user/wobbegong-headless.service",
                 "share/doc/wobbegong-secure-private/THIRD_PARTY_NOTICES.txt"):
        if not (usr / name).is_file():
            raise ValueError(f"Native package lacks {name}")
    return {name: usr / "bin" / name for name in ("wobbegong", "wbgd", "wbg")}, embedded_commit


def check_installed_build(binaries, commit, env):
    version = None
    for name, path in binaries.items():
        result = subprocess.run([str(path), "--version"], env=env, capture_output=True, text=True, timeout=10)
        match = re.fullmatch(rf"{re.escape(name)} (\S+) \({re.escape(commit)}\)", result.stdout.strip())
        if result.returncode or not match:
            raise RuntimeError(f"Installed {name} did not report the expected build commit")
        if version is not None and version != match[1]:
            raise RuntimeError(f"Installed {name} reported a different package version")
        version = match[1]
    return {"build_version": version, "build_source_commit": commit}


def check_running_build(status, expected_build, description):
    if expected_build and any(status.get(key) != value for key, value in expected_build.items()):
        raise RuntimeError(f"{description} did not report the installed package build identity")


@contextmanager
def run_process(command, env, log_path, *, windows_tree=False):
    with log_path.open("wb") as log:
        process = subprocess.Popen(
            command,
            env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            yield process
        finally:
            if process.poll() is None:
                if windows_tree:
                    try:
                        subprocess.run(
                            ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                            capture_output=True, timeout=10, check=False,
                        )
                    except subprocess.TimeoutExpired:
                        pass
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def wait_for(process, description, ready):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"{description} exited early with status {process.returncode}")
        if value := ready():
            return value
        time.sleep(0.1)
    raise RuntimeError(f"{description} did not become ready")


def check_login_page(process, log_path, description, issue_code=None, *, expected_build=None):
    match = wait_for(process, description, lambda: re.search(
        r"Wobbegong E2EE ready at http://127\.0\.0\.1:([1-9][0-9]{0,4})/",
        log_path.read_text(encoding="utf-8", errors="replace"),
    ))
    connection = HTTPConnection("127.0.0.1", int(match[1]), timeout=5)
    try:
        headers = {}
        connection.request("GET", "/")
        response = connection.getresponse()
        if issue_code is not None:
            if (response.status != 200 or response.getheader("Set-Cookie") is not None
                    or b"Connect this browser" not in response.read()):
                raise RuntimeError(f"{description} did not require browser pairing")
            connection.request(
                "POST", "/pair", body=f"code={issue_code()}",
                headers={"Content-Type": "application/x-www-form-urlencoded",
                         "Origin": f"http://127.0.0.1:{match[1]}"},
            )
            response = connection.getresponse()
            cookie = response.getheader("Set-Cookie")
            proof = re.search(rb'name="wbg-origin-proof" content="([a-f0-9]{64})"', response.read())
            if response.status != 200 or not cookie or not proof:
                raise RuntimeError(f"{description} rejected the owner-issued browser code")
            headers = {"Cookie": cookie.split(";", 1)[0], "X-Wbg-Ui-Session": proof[1].decode("ascii")}
            connection.request("GET", "/", headers=headers)
            response = connection.getresponse()
        if response.status != 200 or b'id="security-ribbon"' not in response.read(4096):
            raise RuntimeError(f"{description} did not serve its login page")
        if expected_build:
            response.read()
            connection.request("GET", "/api/v1/status", headers={**headers, "X-Wbg-UI-Request": "1"})
            response = connection.getresponse()
            if response.status != 200:
                raise RuntimeError(f"{description} did not serve paired status")
            check_running_build(json.load(response), expected_build, description)
    finally:
        connection.close()
    return f"http://127.0.0.1:{match[1]}/"


def check_linux_service_readiness(launcher, work):
    with (socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as ready,
          socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied):
        name = "wbg-package-ready-" + secrets.token_hex(16)
        ready.bind("\0" + name)
        ready.settimeout(10)
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        env = {**os.environ, "NOTIFY_SOCKET": "@" + name}
        data_dir = str(work / "readiness check")
        command = [str(launcher), "--data-dir", data_dir, "--offline", "--headless", "--ui-port"]

        def issue_browser_code():
            return subprocess.check_output(
                [launcher.with_name("wbg"), "--data-dir", data_dir, "ui", "access-code"],
                text=True, timeout=5,
            ).strip()

        log = work / "readiness.log"
        with run_process([*command, "0"], env, log) as process:
            notification = ready.recv(128)
            reported_url = subprocess.check_output(
                [launcher.with_name("wbg"), "--data-dir", data_dir, "ui", "url"],
                text=True, timeout=5,
            ).strip()
            if notification != f"READY=1\nSTATUS={reported_url}".encode("ascii"):
                raise RuntimeError("The readiness notification did not report the headless browser URL")
            if check_login_page(process, log, "Linux launcher readiness", issue_browser_code) != reported_url:
                raise RuntimeError("The reported headless browser URL differs from the working listener")
        with run_process([*command, str(occupied.getsockname()[1])], env, log) as process:
            if (process.wait(timeout=10) == 0
                    or b"failed to bind 127.0.0.1 UI gateway" not in log.read_bytes()):
                raise RuntimeError("The Linux launcher did not refuse the occupied UI port")
            ready.setblocking(False)
            try:
                ready.recv(64)
            except BlockingIOError:
                return
            raise RuntimeError("The Linux launcher reported readiness with an occupied UI port")


def read_descriptor(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def run_linux_installer(package, destination, *args, expected_error=None):
    result = subprocess.run(
        [str(package / "install.sh"), *args],
        env={**os.environ, "WBG_INSTALL_PREFIX": str(destination)},
        capture_output=True, text=True, timeout=15,
    )
    if expected_error:
        if result.returncode == 0 or expected_error not in result.stderr:
            raise RuntimeError("Linux installer did not refuse the unrecognized directory")
    elif result.returncode:
        raise RuntimeError(f"Linux installer failed: {result.stderr.strip()}")


def windows_installer_command(package, *arguments):
    return [
        "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
        "-File", str(package / "install.ps1"), *arguments,
    ]


def run_windows_package_script(package, app_data, *arguments):
    return subprocess.run(
        windows_installer_command(package, *arguments),
        env={**os.environ, "LOCALAPPDATA": str(app_data)}, capture_output=True, text=True, timeout=20,
    )


def run_windows_installer(package, app_data):
    result = run_windows_package_script(package, app_data)
    if result.returncode:
        raise RuntimeError(f"Windows installer failed: {result.stderr.strip()}")
    build = hashlib.sha256((package / "SHA256SUMS").read_bytes()).hexdigest()
    install_root = app_data / "WobbegongSecurePrivate"
    installed = install_root / "builds" / build
    if (Path(result.stdout.strip()) != installed
            or (install_root / "current-build.txt").read_text(encoding="ascii") != build):
        raise RuntimeError("Windows installer did not select the verified build")
    return installed


def check_windows_removal(package, app_data, program_dir, vault):
    install_root = program_dir.parent.parent
    selection = install_root / "current-build.txt"
    vault_files = [vault / "vault.db", vault / "vault.salt"]
    original = [path.read_bytes() for path in vault_files]
    extra = program_dir / "keep.txt"
    extra.write_text("keep", encoding="utf-8")
    refused = run_windows_package_script(package, app_data, "-Uninstall")
    if (refused.returncode == 0 or "outside the program payload" not in refused.stderr
            or extra.read_text(encoding="utf-8") != "keep"
            or selection.read_text(encoding="ascii") != program_dir.name):
        raise RuntimeError("Windows removal did not preserve an unrecognized build")
    extra.unlink()

    for _ in range(2):
        result = run_windows_package_script(package, app_data, "-Uninstall")
        if result.returncode:
            raise RuntimeError(f"Windows removal failed: {result.stderr.strip()}")
    if program_dir.parent.exists() or selection.exists():
        raise RuntimeError("Windows removal left managed program files behind")
    if [path.read_bytes() for path in vault_files] != original:
        raise RuntimeError("Windows removal changed the account vault")


def check_package(binaries, *, native=False, embedded_commit=None, runtime_report_commit=None):
    with tempfile.TemporaryDirectory(prefix="wobbegong package smoke ") as work:
        work = Path(work)
        linux = platform.system() == "Linux"
        package = binaries["wobbegong"].parents[1]
        app_data = work / "Test AppData"
        if native:
            check_linux_service_readiness(binaries["wobbegong"], work)
        elif linux:
            program_dir = work / "Installed programs"
            run_linux_installer(package, program_dir)
            binaries = {name: program_dir / "bin" / name for name in binaries}
            check_linux_service_readiness(binaries["wobbegong"], work)
        else:
            program_dir = run_windows_installer(package, app_data)
            binaries = {name: program_dir / extracted.name for name, extracted in binaries.items()}

        data_root = work / "Fresh test data" if linux else app_data / "Wobbegong"
        env = {**os.environ, "WBG_DATA_DIR": str(data_root)}
        expected_build = check_installed_build(binaries, embedded_commit, env) if embedded_commit else None
        profile = "package-check"
        selection = ["--profile", profile]
        vault = data_root / "profiles" / profile
        descriptor = vault / "daemon-ipc.json"
        passphrase = secrets.token_urlsafe(24) + "\n"
        cli = [str(binaries["wbg"]), *selection]

        def call(*args, password=None, stage="Packaged desktop launcher"):
            result = subprocess.run(
                [*cli, *args], env=env, input=password, text=True, capture_output=True, timeout=15,
            )
            if result.returncode:
                raise RuntimeError(f"{stage}: wbg {' '.join(args[:2])} exited with status {result.returncode}")
            response = json.loads(result.stdout)
            if args == ("status",):
                check_running_build(response, expected_build, stage)
            return response

        def issue_browser_code():
            result = subprocess.run(
                [*cli, "ui", "access-code"], env=env, capture_output=True, text=True, timeout=15,
            )
            if result.returncode:
                raise RuntimeError("wbg could not issue the browser access code")
            return result.stdout.strip()

        def check_existing_vault(label):
            locked = call("status", stage=label)
            if locked["vault_status"] != "found" or locked["unlocked"]:
                raise RuntimeError(f"{label} did not find the existing locked vault")
            call("account", "unlock", "--passphrase-stdin", password=passphrase, stage=label)
            attached = call("status", stage=label)
            if not attached["unlocked"] or attached["account"]["account_id"] != account["account_id"]:
                raise RuntimeError(f"{label} did not reopen the same account")
            call("account", "lock", stage=label)

        desktop_log = work / "desktop.log"
        desktop_command = [str(binaries["wobbegong"]), *selection, "--offline", "--headless", "--ui-port", "0"]
        with run_process(desktop_command, env, desktop_log) as desktop:
            check_login_page(desktop, desktop_log, "Packaged desktop launcher", issue_browser_code,
                             expected_build=expected_build)
            if call("status")["vault_status"] != "missing":
                raise RuntimeError("Fresh smoke vault did not start empty")
            account = call("account", "create", "--alias", "Package check", "--passphrase-stdin",
                           password=passphrase)
            started = call("status")
            if not started["unlocked"] or started["account"]["account_id"] != account["account_id"]:
                raise RuntimeError("CLI could not see the account in the packaged desktop daemon")
            call("account", "lock")

        if not native and linux:
            previous_inode = binaries["wbgd"].stat().st_ino
            install_command = [str(package / "install.sh"), "--headless", *selection]
            install_env = {**env, "WBG_INSTALL_PREFIX": str(program_dir)}
            install_log = work / "install-headless.log"
            with run_process(install_command, install_env, install_log) as installed:
                check_login_page(installed, install_log, "Headless installer", issue_browser_code,
                                 expected_build=expected_build)
                if any(work.glob(".wobbegong-install.*")):
                    raise RuntimeError("Headless installer left staged program files")
                check_existing_vault("Headless installer")
            if binaries["wbgd"].stat().st_ino == previous_inode:
                raise RuntimeError("Reinstall did not replace the standalone daemon binary")

            vault_files = [vault / "vault.db", vault / "vault.salt"]
            original = [path.read_bytes() for path in vault_files]
            extra = program_dir / "bin" / "keep.txt"
            extra.write_text("keep", encoding="utf-8")
            program_only = "program-only directory"
            run_linux_installer(package, program_dir, "--uninstall", expected_error=program_only)
            if extra.read_text(encoding="utf-8") != "keep" or not all(
                binary.is_file() for binary in binaries.values()
            ):
                raise RuntimeError("Refused removal changed the program directory")
            extra.unlink()
            alias = work / "Linked programs"
            alias.symlink_to(program_dir, target_is_directory=True)
            run_linux_installer(package, alias, "--uninstall", expected_error=program_only)
            run_linux_installer(package, vault, "--uninstall", expected_error=program_only)

            run_linux_installer(package, program_dir, "--uninstall")
            run_linux_installer(package, program_dir, "--uninstall")
            if program_dir.exists() or any(work.glob(".wobbegong-remove.*")):
                raise RuntimeError("Linux uninstall left program files behind")
            if [path.read_bytes() for path in vault_files] != original:
                raise RuntimeError("Linux uninstall changed the account vault")
            run_linux_installer(package, program_dir)
        elif not native:
            install_command = windows_installer_command(package, "-Headless", "-Profile", profile)
            install_env = {**env, "LOCALAPPDATA": str(app_data)}
            install_log = work / "install-headless.log"
            with run_process(install_command, install_env, install_log, windows_tree=True) as installed:
                check_login_page(installed, install_log, "Windows headless installer", issue_browser_code,
                                 expected_build=expected_build)
                check_existing_vault("Windows headless installer")
                if (app_data / "WobbegongSecurePrivate" / "current-build.txt").read_text(
                    encoding="ascii"
                ) != program_dir.name:
                    raise RuntimeError("Windows headless reinstall changed the selected build")
            check_windows_removal(package, app_data, program_dir, vault)
            run_windows_installer(package, app_data)

        # A launcher terminated during reinstall can leave its descriptor behind.
        previous_descriptor = read_descriptor(descriptor)

        def headless_ready():
            current = read_descriptor(descriptor)
            return current is not None and current != previous_descriptor

        daemon_command = [str(binaries["wbgd"]), *selection, "--offline"]
        with run_process(daemon_command, env, work / "headless.log") as headless:
            wait_for(headless, "standalone daemon", headless_ready)
            check_existing_vault("Standalone daemon")
        if runtime_report_commit is not None:
            return collect_linux_runtime(binaries, runtime_report_commit)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path, help="trusted extracted desktop archive or native Linux package file")
    parser.add_argument("--commit", required=True, help="full commit ID from the trusted source checkout")
    parser.add_argument("--runtime-report", type=Path, help="new file for the Linux startup library report")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{40}", args.commit):
        parser.error("--commit must be a full lowercase Git commit ID")
    if platform.system() not in {"Linux", "Windows"}:
        parser.error("run this package smoke check on Linux or Windows")
    if args.runtime_report is not None and platform.system() != "Linux":
        parser.error("--runtime-report requires a Linux test host")
    try:
        package = args.package.resolve(strict=True)
        report_commit = args.commit if args.runtime_report is not None else None
        native = package.is_file()
        if native:
            if platform.system() != "Linux":
                raise ValueError("Native package checks require Linux")
            with tempfile.TemporaryDirectory(prefix="wobbegong native package ") as payload:
                binaries, embedded_commit = extract_native_package(package, Path(payload), args.commit)
                report = check_package(binaries, native=True, embedded_commit=embedded_commit,
                                       runtime_report_commit=report_commit)
        else:
            binaries, embedded_commit = verify_package(package, args.commit)
            report = check_package(binaries, embedded_commit=embedded_commit, runtime_report_commit=report_commit)
        if args.runtime_report is not None:
            with tempfile.TemporaryDirectory(dir=args.runtime_report.parent) as directory:
                staged = Path(directory) / "runtime-report.json"
                staged.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                os.link(staged, args.runtime_report)
    except (KeyError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as err:
        parser.exit(1, f"Desktop package smoke check failed: {err}\n")
    if native:
        steps = "Native Linux package desktop startup, browser pairing, systemd readiness"
    elif platform.system() == "Linux":
        steps = "Linux install, headless reinstall, uninstall, desktop startup"
    else:
        steps = "Windows install, headless reinstall, desktop startup"
    identity = ", running build identity," if embedded_commit else ""
    print(f"{steps}{identity} and standalone vault reopen passed ({args.commit}).")


if __name__ == "__main__":
    main()
