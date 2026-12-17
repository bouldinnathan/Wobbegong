"""Build a trusted checkout and install it with the managed Linux installer."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

from packaged_ui import SOURCE_COMMIT_ENV


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "packaging/wobbegong-secure-linux"
PROGRAMS = ("wobbegong", "wbgd", "wbg")
NATIVE_RECOVERY_PROGRAMS = (
    "wobbegong-native-profile-launcher", "wobbegong-encrypted-profile-client", "wobbegong-device-recovery",
)
NATIVE_PROFILE_PROGRAMS = (
    *NATIVE_RECOVERY_PROGRAMS,
    "wobbegong-authentication-ceremony-host", "wobbegong-authentication-prompt",
    "wobbegong-native-authentication-worker", "wobbegong-client-exec-evidence",
    "wobbegong-native-attempt-service",
)
NATIVE_UNIT_TEMPLATES = (
    "wobbegong-revocation-receiver@.service",
    "wobbegong-revocation-retry@.service",
    "wobbegong-revocation-retry@.timer",
)
NATIVE_PROGRAMS_BY_OPTION = {
    "--native-recovery-tools": NATIVE_RECOVERY_PROGRAMS,
    "--native-profile-tools": NATIVE_PROFILE_PROGRAMS,
}


def native_build_arguments(program_names, private_recovery_quic):
    if program_names not in (NATIVE_RECOVERY_PROGRAMS, NATIVE_PROFILE_PROGRAMS):
        raise ValueError("Choose an exact native recovery program set")
    command = ["-p", "wobbegong-secure-endpoint", "-p", "wobbegong-secure-client-gtk-control"]
    features = [
        "wobbegong-secure-endpoint/native-linux-client-launcher-evidence",
        "wobbegong-secure-endpoint/native-device-recovery-desktop",
        "wobbegong-secure-client-gtk-control/linux-gtk-profile-client",
    ]
    if private_recovery_quic:
        features.append("wobbegong-secure-endpoint/native-device-recovery-quic-evidence")
    if program_names == NATIVE_PROFILE_PROGRAMS:
        command.extend(["-p", "wobbegong-secure-client-session"])
        features.extend([
            "wobbegong-secure-endpoint/native-linux-profile-creation-ceremony-evidence",
            "wobbegong-secure-endpoint/native-linux-core-unlock-composition-evidence",
            "wobbegong-secure-endpoint/native-linux-authentication-attempt-service-evidence",
            "wobbegong-secure-client-gtk-control/linux-gtk-creation-prompt-client",
            "wobbegong-secure-client-gtk-control/linux-gtk-profile-recovery-entry",
            "wobbegong-secure-client-session/linux-client-exec-evidence",
        ])
        if private_recovery_quic:
            features.append("wobbegong-secure-endpoint/native-linux-live-private-revocation-evidence")
    command.extend(["--features", ",".join(features)])
    for name in program_names:
        command.extend(["--bin", name])
    return command


def clean_source_commit():
    try:
        root = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"], cwd=ROOT, stderr=subprocess.DEVNULL, text=True,
        ).rstrip("\n")
        if Path(root).resolve() != ROOT:
            return None
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, stderr=subprocess.DEVNULL, text=True,
        ).strip()
        changes = subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=ROOT, stderr=subprocess.DEVNULL, text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return revision if not changes and re.fullmatch(r"[0-9a-f]{40}", revision) else None


def build_programs(target_dir, program_names, private_recovery_quic):
    environment = os.environ.copy()
    environment.pop(SOURCE_COMMIT_ENV, None)
    revision = clean_source_commit()
    if revision is not None:
        environment[SOURCE_COMMIT_ENV] = revision
    cargo_home = Path(environment.get("CARGO_HOME") or Path.home() / ".cargo").expanduser()
    rustup = shutil.which("rustup") or shutil.which("rustup", path=str(cargo_home / "bin"))
    cargo = "cargo"
    if rustup:
        cargo_path = Path(subprocess.check_output(
            [rustup, "which", "cargo"], cwd=ROOT, text=True,
        ).strip())
        if not cargo_path.is_absolute() or not cargo_path.is_file():
            raise ValueError("Rustup did not identify an installed Cargo executable.")
        cargo = str(cargo_path)
        environment["PATH"] = os.pathsep.join([str(cargo_path.parent), *os.get_exec_path(environment)])

    command = [cargo, "build", "--locked"]
    if program_names == PROGRAMS:
        command.extend(["-p", "wbg-daemon", "--bins"])
    else:
        command.extend(native_build_arguments(program_names, private_recovery_quic))
        # Keep the independently authorized executables below the launcher's staging limit.
        environment.update(CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0")
    command.extend(["--target-dir", target_dir, "--message-format=json-render-diagnostics"])
    result = subprocess.run(
        command,
        cwd=ROOT, env=environment, stdout=subprocess.PIPE, text=True, check=True,
    )
    if revision is not None and clean_source_commit() != revision:
        raise ValueError("The checked-out source changed during the build. Retry from the intended checkout.")
    programs = {}
    for line in result.stdout.splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event.get("reason") == "compiler-artifact" and event.get("executable"):
            name = event["target"]["name"]
            if name in program_names:
                programs[name] = Path(event["executable"])
    if programs.keys() != set(program_names):
        raise ValueError("Cargo did not report all requested Wobbegong executables.")
    return programs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--desktop", action="store_true", help="install and open Wobbegong")
    modes.add_argument("--router", nargs=2, metavar=("LISTEN", "PIN"),
                       help="install and start the private systemd router on an approved network")
    modes.add_argument("--headless-service", action="store_true", help="install the systemd user service")
    modes.add_argument("--uninstall", action="store_true", help="remove the managed programs")
    modes.add_argument(
        "--uninstall-service", action="store_true", help="remove the systemd user service and programs",
    )
    native_tools = parser.add_mutually_exclusive_group()
    native_tools.add_argument(
        "--native-recovery-tools", dest="native_tools", action="store_const", const="--native-recovery-tools",
        help="manage the opt-in Linux native profile recovery tools",
    )
    native_tools.add_argument(
        "--native-profile-tools", dest="native_tools", action="store_const", const="--native-profile-tools",
        help="manage tools for native account creation, unlock, and recovery",
    )
    parser.add_argument(
        "--private-recovery-quic", action="store_true",
        help="build the manually paired private QUIC commands into the native recovery tools",
    )
    parser.add_argument("--data-dir", type=Path, help="existing absolute vault path for the service")
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("the managed source installer requires Linux")
    if args.data_dir is not None and (not args.headless_service or not args.data_dir.is_absolute()):
        parser.error("--data-dir requires --headless-service and an absolute path")
    if args.native_tools and (args.desktop or args.router or args.headless_service or args.uninstall_service):
        parser.error(f"{args.native_tools} manages tools for device-bound profiles outside the headless service")
    if args.private_recovery_quic and (args.native_tools is None or args.uninstall):
        parser.error("--private-recovery-quic requires installing the native profile or recovery tools")

    options = [args.native_tools] if args.native_tools else []
    if args.uninstall or args.uninstall_service:
        mode = "--uninstall" if args.uninstall else "--uninstall-service"
        return subprocess.run(["/bin/sh", PACKAGE / "install.sh", *options, mode], check=False).returncode

    if args.desktop:
        options.append("--desktop")
    if args.router:
        options.extend(["--router", *args.router])
    if args.headless_service:
        options.append("--headless-service")
    if args.data_dir is not None:
        options.extend(["--data-dir", args.data_dir])
    target_dir = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
    program_names = NATIVE_PROGRAMS_BY_OPTION.get(args.native_tools, PROGRAMS)
    programs = build_programs(target_dir, program_names, args.private_recovery_quic)
    with tempfile.TemporaryDirectory(prefix="wbg-source-install-", dir=target_dir) as directory:
        stage = Path(directory)
        (stage / "bin").mkdir()
        checksums = []
        for name in program_names:
            relative_path = f"bin/{name}"
            digest = hashlib.sha256()
            with programs[name].open("rb") as source:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(chunk)
            shutil.copyfile(programs[name], stage / relative_path)
            checksums.append(f"{digest.hexdigest()}  {relative_path}\n")
        (stage / "SHA256SUMS").write_text("".join(checksums), encoding="ascii")
        shutil.copyfile(PACKAGE / "install.sh", stage / "install.sh")
        if args.headless_service:
            unit = "wobbegong-headless.service"
            shutil.copyfile(PACKAGE / unit, stage / unit)
        if args.router:
            for name in ("install-router.sh", "wobbegong-router.service"):
                shutil.copyfile(PACKAGE / name, stage / name)
        return subprocess.run(["/bin/sh", stage / "install.sh", *options], check=False).returncode


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        sys.exit(error.returncode)
    except (OSError, ValueError) as error:
        sys.exit(f"Could not install Wobbegong from source. {error}")
    except KeyboardInterrupt:
        sys.exit(130)
