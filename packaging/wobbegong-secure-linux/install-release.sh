#!/bin/sh
set -eu

feed='https://raw.githubusercontent.com/bouldinnathan/Wobbegong/refs/heads/packages'
publisher='6FBAD2C7D57EFB7F47EDCC0866CED987EB41D252'
mode=desktop
update_mode=default
unattended=no
system_upgrade=no
limited=no
role_selected=no

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

notice_failure() {
    # Only fixed reason codes cross into Settings. Keep diagnostics on stderr.
    if [ "${WBG_UPDATE_CHECK_FORMAT-}" = state-v2 ]; then printf '%s\n' "$1"; fi
    die "$2"
}

require_notice_tool() {
    command -v "$1" >/dev/null || notice_failure "missing-$1" "Install $1 first, then retry."
}

package_version() {
    case "$1" in ''|*[!0-9.-]*) die 'Choose an exact package version such as 0.1.3-1.' ;; esac
    printf '%s\n' "$1" | grep -Eq '^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}-[0-9]{1,6}$' ||
        die 'Choose an exact package version such as 0.1.3-1.'
}

release_fetch() {
    require_notice_tool curl
    curl --disable --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 240 \
        --max-filesize "$3" -fsSL "$1" -o "$work/$2" &&
        [ -s "$work/$2" ] && [ "$(wc -c <"$work/$2")" -le "$3" ] ||
        notice_failure download 'Release download failed. Check the connection and confirm the publisher offers this channel or revision.'
}

verify_release_signature() {
    # The embedded Settings check distinguishes a missing download from
    # a notice we received but could not authenticate. No diagnostics cross.
    if [ "${WBG_UPDATE_CHECK_FORMAT-}" = state-v2 ] && [ "$1" = index.json ]; then
        printf 'checking\n'
    fi
    gpg --no-options --homedir "$work/gnupg" --batch --no-auto-key-retrieve \
        --no-default-keyring --keyring "$work/publisher.gpg" --status-fd 1 \
        --verify "$work/$1.sig" "$work/$1" >"$work/signature" 2>"$work/diagnostic" &&
        awk -v key="$index_signer" '
            $1 == "[GNUPG:]" && $2 == "VALIDSIG" { count++; trusted = (NF == 12 && $12 == key) }
            $1 == "[GNUPG:]" && $2 ~ /^(EXPKEYSIG|EXPSIG|REVKEYSIG|BADSIG|ERRSIG)$/ { bad = 1 }
            END { exit !(count == 1 && trusted && !bad) }
        ' "$work/signature" || die 'Release file failed publisher verification. Nothing was installed.'
}

lock_update_state() {
    require_notice_tool flock
    require_notice_tool python3
    mkdir -p -m 0700 -- "$pause_dir"
    [ -d "$pause_dir" ] && [ ! -L "$pause_dir" ] || die 'Use a private installer state directory without links.'
    exec 9< "$pause_dir"
    flock -n 9 || notice_failure installer-busy 'Another installer or notice check is running. Wait for it to finish and try again.'
}

# The installed portable launcher and the installer must interpret the
# same per-publisher file identically. Only embed code from this script.
pause_reader() {
    cat <<'PAUSE_READER'
import os, re, stat


def version(text):
    if not re.fullmatch(r"(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}-[1-9][0-9]{0,5}", text):
        raise ValueError
    return tuple(map(int, re.split("[.-]", text)))


def previous_pause(directory, record, lock):
    info = os.fstat(lock)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
            or not os.path.samestat(info, os.lstat(directory))):
        raise ValueError
    try:
        fd = os.open(record, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=lock)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as saved:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                or info.st_nlink != 1 or not 0 < info.st_size <= 28):
            raise ValueError
        text = saved.read(29).decode("ascii")
        version(text)
        return text
PAUSE_READER
}

check_release_index() {
    # The caller authenticates channel indexes before either pass. An exact
    # or offline install also honors pauses already seen by this login.
    reader=$(pause_reader) || die 'Cannot load the update notice reader.'
    check=$(cat <<'INDEX'
import hashlib, json, secrets, sys, time
from pathlib import Path

folder, channel, phase, publisher, directory, requested, destination, prefix = sys.argv[1:]
folder = Path(folder)
system = phase in ("system", "system-floor")
kind = "native" if system else "portable"
scope = "native-stable" if system else (channel or "stable")
record = f"{scope}-x86_64-{publisher}.through"


def unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def remember_pause(through):
    name = ".pending-" + secrets.token_hex(12)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=9)
    try:
        with os.fdopen(fd, "wb") as saved:
            saved.write(through.encode("ascii"))
            saved.flush()
            os.fsync(fd)
        os.replace(name, record, src_dir_fd=9, dst_dir_fd=9)
        os.fsync(9)
    except BaseException:
        try:
            os.unlink(name, dir_fd=9)
        except FileNotFoundError:
            pass
        raise


def installed_version():
    # Compare the launcher's relative link without opening the vault or
    # executing any of the installed programs.
    def private(path):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError

    root = Path(destination)
    try:
        private(root)
        target = os.readlink(root / "current")
        if not target.startswith(prefix):
            sys.exit("Portable channel or publisher mismatch. Check the selected directory.")
        number = target[len(prefix):]
        version(number)
        private(root / target)
        return number
    except (ValueError, OSError):
        sys.exit("Cannot identify the installed version. Choose an existing private portable directory.")


def report(offer=None):
    installed = requested if system else installed_version()
    newer = offer is not None and version(offer) > version(installed)
    affected = floor and version(installed) <= version(floor)
    # The local Settings action consumes a fixed result, never diagnostic text.
    output = os.environ.get("WBG_UPDATE_CHECK_FORMAT")
    if output in ("state", "state-v2"):
        if affected or offer is None:
            result, code = ("withdrawn-update" if newer else "withdrawn"), 3
        else:
            result = "available" if newer else "current" if offer == installed else "newer"
            code = 2 if newer else 0
        if output == "state-v2":
            print(result, installed, offer or "-", expires)
        else:
            print(result)
        sys.exit(code)
    if affected or offer is None:
        if system:
            print(f"The publisher withdrew system packages through {floor}.", file=sys.stderr)
        else:
            print(f"Portable updates paused through {floor}.", file=sys.stderr)
        if affected:
            action = "Keep your data" if system else "Close the app, keep your data"
            print(f"The installed version is affected ({installed}). {action} and check the "
                  "publisher's security notice.", file=sys.stderr)
        else:
            print(f"Installed {installed} is above the paused range.", file=sys.stderr)
        if newer:
            next_step = ("Check that your package manager offers this revision before upgrading."
                         if system else "Run the matching installer to update.")
            print(f"Newer signed offer {offer}. {next_step}", file=sys.stderr)
        elif system:
            print("Wait for a newer signed revision. A cached package may still be listed.", file=sys.stderr)
        sys.exit(3)
    if newer:
        print(f"Installed {installed}. Newer signed offer {offer}.")
        if system:
            print("Check that your package manager offers this revision before upgrading.")
        sys.exit(2)
    if offer == installed:
        print(f"Installed {installed} matches the signed offer.")
    else:
        print(f"Installed {installed} is newer than the signed offer {offer}. Keep the newer version.")
    sys.exit(0)


def stop(through):
    if phase == "check" or system:
        report()
    sys.exit(f"Portable updates paused through {through}. Nothing was installed. "
             "Check the publisher's security notices before using an affected version. "
             "Keep your data and wait for a newer signed revision.")


try:
    floor = previous_pause(directory, record, 9)
except (ValueError, OSError):
    sys.exit(f"Cannot read {kind} update restrictions. Check the private installer state directory.")

try:
    if phase == "system-floor":
        if floor and requested and version(requested) <= version(floor):
            sys.exit(f"The publisher has withdrawn system packages through {floor}. "
                     "Keep your data and choose a newer signed revision.")
        print(floor or "")
        sys.exit(0)
    if phase == "exact":
        if floor and version(requested) <= version(floor):
            stop(floor)
        sys.exit(0)
    index = json.loads((folder / "index.json").read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(index, dict):
        raise ValueError
    paused = index.get("schema") == f"wobbegong-{kind}-pause-v1"
    fields = {"schema", "channel", "architecture", "issued_at", "expires_at"}
    if paused or system or "through" in index:
        fields.add("through")
    if not paused:
        fields.update({"version"} if system else {"version", "size", "sha256"})
    if (set(index) != fields or (not paused and index["schema"] != f"wobbegong-{kind}-v1")
            or index["channel"] != channel or index["architecture"] != "x86_64"
            or any(type(index[key]) is not int for key in ("issued_at", "expires_at"))):
        raise ValueError
    issued, expires = index["issued_at"], index["expires_at"]
    if not 0 <= issued <= time.time() < expires <= issued + 31 * 86400:
        sys.exit(f"{kind.title()} channel expired or not yet valid. Check the clock and request a fresh signed index.")
    through = index.get("through")
    if not paused:
        offered = version(index["version"])
        if (through is not None or (not system and "through" in index)) and offered <= version(through):
            raise ValueError
        if not system and (not re.fullmatch("[0-9a-f]{64}", index["sha256"]) or type(index["size"]) is not int
                           or not 0 < index["size"] <= 134217728):
            raise ValueError
    # A corrected offer also warns logins that missed the pause.
    # Never persist a restriction until the entire notice has been validated.
    if (paused or through is not None) and version(through) > (version(floor) if floor else ()):
        try:
            remember_pause(through)
        except OSError:
            sys.exit(f"{kind.title()} updates paused. Could not save the restriction. Check free space and permissions.")
        floor = through
    if paused:
        stop(floor)
    if floor and offered <= version(floor):
        stop(floor)
    if phase == "check" or system:
        report(index["version"])
    if phase == "payload":
        data = folder / "payload"
        digest = hashlib.sha256()
        with data.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if data.stat().st_size != index["size"] or digest.hexdigest() != index["sha256"]:
            sys.exit("The package does not match the signed portable channel.")
    print(index["version"])
except (TypeError, ValueError, RecursionError, OSError):
    sys.exit(f"Invalid {kind} channel index. Check the selected channel and its publisher.")
INDEX
    ) || die 'Cannot load the update notice check.'
    python3 -I - "$work" "$channel" "$1" "$index_signer" "$pause_dir" "${version-}" "${destination-}" "${release_prefix-}" <<PROGRAM
$reader
$check
PROGRAM
}

# Reuse this login's verified native notice without contacting a server.
# A first installation has no installer state and needs no extra tools.
native_floor=
native_state_locked=no
check_native_offer() {
    pause_dir=${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-installer
    case "$pause_dir" in /*) ;; *) die 'Use an absolute state directory for update notices.' ;; esac
    if [ -e "$pause_dir" ] || [ -L "$pause_dir" ]; then
        lock_update_state
        native_state_locked=yes
        native_floor=$(work=. channel=stable index_signer="$publisher" version="${1-}" check_release_index system-floor)
    fi
}

download_portable() {
    if [ "$channel" = preview ]; then
        package_base=$feed/portable/preview
        release_fetch "$package_base/wobbegong.gpg" publisher.gpg 262144
    else
        package_base=$feed/arch/x86_64
        release_fetch "$feed/wobbegong.gpg" publisher.gpg 262144
    fi
    if [ -n "$channel" ]; then
        release_fetch "$feed/portable/$channel/index.json" index.json 2048
        release_fetch "$feed/portable/$channel/index.json.sig" index.json.sig 65536
        verify_release_signature index.json
        if [ "$check_only" = yes ]; then
            check_release_index check
            return
        fi
        version=$(check_release_index metadata)
        package_version "$version"
        package="wobbegong-$version-x86_64.pkg.tar.zst"
    fi
    release_fetch "$package_base/$package.sig" payload.sig 65536
    release_fetch "$package_base/$package" payload 134217728
}
stage_portable_transfer() {
    # Nothing on the transfer is executed. Copy through descriptors before
    # verification so replacing a file cannot change the verified payload.
    python3 -I - "$work" "$package" "$1" <<'TRANSFER'
import os, stat, sys
from pathlib import Path

work, package, source = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
try:
    folder = os.open(Path(source), os.O_DIRECTORY | os.O_NOFOLLOW)
    for name, output, limit in (
        ("wobbegong.gpg", "publisher.gpg", 262144),
        (package + ".sig", "payload.sig", 65536),
        (package, "payload", 134217728),
    ):
        fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=folder)
        with os.fdopen(fd, "rb") as src, (work / output).open("xb") as dst:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
                sys.exit("Invalid portable transfer file type or size.")
            remaining = info.st_size
            while remaining:
                chunk = src.read(min(remaining, 1024 * 1024))
                if not chunk:
                    sys.exit("The portable transfer is incomplete.")
                dst.write(chunk)
                remaining -= len(chunk)
            if src.read(1):
                sys.exit("The portable transfer changed while being copied.")
except OSError:
    sys.exit("Cannot stage the portable transfer. Check the version, three regular files, permissions and free space.")
TRANSFER
}

# Install only the desktop payload of an approved, signed release. This path
# never adds a system trust anchor, registers services or runs package hooks.
portable_install() {
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    umask 077
    [ "$(id -u)" -ne 0 ] || die 'Run portable setup as your regular desktop user.'
    channel=
    check_only=no
    index_signer=$publisher
    release_prefix=release-
    case "$1" in
        --check-portable|--check-portable-preview) check_only=yes ;;
    esac
    case "$1" in
        --prepare-portable)
            [ "$#" -eq 3 ] && [ -n "$3" ] || die 'Use --prepare-portable VERSION NEW_DIRECTORY.' ;;
        --portable-offline)
            [ "$#" -ge 3 ] && [ "$#" -le 4 ] && [ -n "$3" ] ||
                die 'Use --portable-offline VERSION TRANSFER [ABSOLUTE_DIRECTORY].'
            destination=${4-"$HOME/Wobbegong-portable"} ;;
        --check-portable|--portable)
            if [ "$check_only" = yes ]; then
                [ "$#" -le 3 ] && [ "${2-}" = stable ] || die 'Use --check-portable stable [ABSOLUTE_DIRECTORY].'
            fi
            [ "$#" -ge 2 ] && [ "$#" -le 3 ] || die 'Use --portable VERSION or --portable stable, optionally followed by an absolute directory.'
            if [ "$2" = stable ]; then channel=stable; fi
            destination=${3-"$HOME/Wobbegong-portable"} ;;
        --check-portable-preview|--portable-preview)
            [ "$#" -ge 2 ] && [ "$#" -le 3 ] || die "Use $1 FINGERPRINT [ABSOLUTE_DIRECTORY]."
            case "$2" in ''|*[!A-F0-9]*) die 'Use the full uppercase preview publisher fingerprint.' ;; esac
            [ "${#2}" -eq 40 ] && [ "$2" != "$publisher" ] ||
                die 'Preview requires an independently verified, distinct publisher fingerprint.'
            index_signer=$2
            channel=preview
            release_prefix=preview-$index_signer-
            destination=${3-"$HOME/Wobbegong-preview"} ;;
    esac
    if [ -z "$channel" ]; then
        version=$2
        package_version "$version"
        package="wobbegong-$version-x86_64.pkg.tar.zst"
    fi
    work=$(mktemp -d /tmp/wobbegong-portable.XXXXXXXX)
    trap 'rm -r -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    pause_dir=${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-installer
    case "$pause_dir" in /*) ;; *) die 'Use an absolute state directory for portable updates.' ;; esac
    # Keep the same lock from the pause check through the final switch.
    # Preparing a data-only transfer needs no new tools on a fresh host.
    if [ "$1" != --prepare-portable ] || [ -e "$pause_dir" ] || [ -L "$pause_dir" ]; then
        lock_update_state
        if [ -z "$channel" ]; then check_release_index exact; fi
    fi
    if [ "$1" = --prepare-portable ]; then
        mkdir -m 0700 -- "$3" || die 'Choose a new directory for this transfer.'
        download_portable
        cp -- "$work/publisher.gpg" "$3/wobbegong.gpg"
        cp -- "$work/payload.sig" "$3/$package.sig"
        cp -- "$work/payload" "$3/$package"
        echo 'Downloaded three files. Verify them on the receiving desktop with its trusted installer and the approved version.'
        return
    fi
    case "$destination" in /*) ;; *) die 'Use an absolute path for the portable desktop.' ;; esac
    [ "$(uname -sm)" = "Linux x86_64" ] || die 'Portable setup requires Linux x86-64.'
    require_notice_tool gpg
    mkdir -m 0700 "$work/gnupg"
    if [ "$check_only" = yes ]; then
        download_portable
        return
    fi
    command -v zstd >/dev/null || die 'Install zstd first, then retry portable setup.'
    if [ "$1" = --portable-offline ]; then
        stage_portable_transfer "$3"
    else
        download_portable
    fi
    verify_release_signature payload
    if [ -n "$channel" ]; then
        check_release_index payload >/dev/null
    fi

    reader=$(pause_reader) || die 'Cannot load the portable notice reader.'
    python3 -I - "$work" "$version" "$destination" "$1" "$release_prefix" "$index_signer" "$reader" <<'PORTABLE'
import fcntl, http.client, json, os, re, resource, shlex, shutil, signal, stat, subprocess, sys, tarfile, tempfile, time
from pathlib import Path

work, version, root = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
if sys.version_info < (3, 9):
    sys.exit("Portable setup requires Python 3.9 or newer.")
programs = {"wobbegong", "wbg", "wbgd"}
members = {f"usr/bin/{name}": name for name in programs}
members.update({
    ".PKGINFO": ".PKGINFO",
    "usr/share/doc/wobbegong/build.json": "build.json",
    "usr/share/doc/wobbegong/THIRD_PARTY_NOTICES.txt": "THIRD_PARTY_NOTICES.txt",
    "usr/share/licenses/wobbegong/LICENSE": "LICENSE",
})


def release_number(text):
    if not re.fullmatch(r"(?:0|[1-9]\d{0,5})(?:\.(?:0|[1-9]\d{0,5})){2}-[1-9]\d{0,5}", text, re.ASCII):
        sys.exit("Invalid portable release number.")
    return tuple(map(int, re.split("[.-]", text)))


def require_private(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        sys.exit("Use a private folder you own (mode 0700), without symbolic links.")


def check_startup(stage):
    # Use only the authenticated files and disposable state. In particular,
    # never migrate a real vault as a side effect of qualifying a new build.
    home = stage.parent / "startup"
    home.mkdir(0o700)
    data = home / "data"
    data.mkdir(0o700)
    environment = {"HOME": str(home), "TMPDIR": str(home), "PATH": "/usr/bin:/bin",
                   "LC_ALL": "C", "TOKIO_WORKER_THREADS": "2"}
    options = dict(cwd=home, env=environment, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 8

    def remaining():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError
        return seconds

    def cli(*args):
        return subprocess.run([stage / "wbg", "--data-dir", data, *args], **options,
                              stdout=subprocess.PIPE, timeout=remaining())

    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)

    # Allow cleanup below to reap the temporary desktop on a closed terminal.
    handlers = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGHUP, signal.SIGTERM)}
    try:
        app = subprocess.Popen([stage / "wobbegong", "--offline", "--no-open", "--ui-port",
                                "0", "--data-dir", data], **options, start_new_session=True,
                               stdout=subprocess.DEVNULL)
        try:
            while app.poll() is None:
                address = cli("ui", "url", "--port")
                if not address.returncode:
                    break
                time.sleep(min(0.1, remaining()))
            else:
                raise ValueError
            port = address.stdout.strip()
            if not re.fullmatch(rb"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
                raise ValueError
            result = cli("status")
            state = json.loads(result.stdout)
            if (result.returncode or not isinstance(state, dict) or state.get("unlocked") is not False
                    or state.get("vault_exists") is not False):
                raise ValueError
            ui = http.client.HTTPConnection("127.0.0.1", int(port), timeout=remaining())
            try:
                ui.request("GET", "/")
                page = ui.getresponse()
                if (page.status != 200 or page.headers.get_content_type() != "text/html"
                        or b"Wobbegong" not in page.read(65536) or app.poll() is not None):
                    raise ValueError
            finally:
                ui.close()
        finally:
            if app.poll() is None:
                app.send_signal(signal.SIGINT)
                try:
                    app.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    app.kill()
                    app.wait()
    except (OSError, ValueError, subprocess.SubprocessError, http.client.HTTPException):
        if (root / "current").is_symlink():
            sys.exit("Portable startup check failed. Your existing version and data are unchanged. "
                     "Reopen with current/start or try a newer signed update.")
        sys.exit("Portable startup check failed. No version was installed. "
                 "Check that the destination allows running programs and that loopback works.")
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)


def unpack(stage):
    # Bound decompression independently of the download limit. Never extract
    # a path, link, mode or ownership value supplied by the archive.
    with tempfile.TemporaryFile(dir=work) as plain:
        soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
        cap = 192 * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_FSIZE, (cap if soft < 0 else min(cap, soft), hard))
        subprocess.run(["zstd", "-qdc", "--memory=128MB", work / "payload"], stdout=plain, check=True)
        plain.seek(0)
        with tarfile.open(fileobj=plain, mode="r:") as archive:
            seen = set()
            for entry in archive:
                if entry.name not in members:
                    continue
                if entry.name in seen or not entry.isfile() or entry.size <= 0 or entry.issparse():
                    sys.exit("Invalid portable package member.")
                seen.add(entry.name)
                name = members[entry.name]
                with archive.extractfile(entry) as source, (stage / name).open("xb") as target:
                    shutil.copyfileobj(source, target)
                if name in programs:
                    (stage / name).chmod(0o700)
            if seen != members.keys():
                sys.exit("The portable package is incomplete.")
    fields = (stage / ".PKGINFO").read_text().splitlines()
    for key, expected in (("pkgname", "wobbegong"), ("pkgver", version), ("arch", "x86_64")):
        if [row for row in fields if row.startswith(key + " = ")] != [key + " = " + expected]:
            sys.exit("The signed package does not match the approved version or platform.")
    manifest = json.loads((stage / "build.json").read_text())
    if (manifest["architecture"] != "x86_64" or
            f'{manifest["release_version"]}-{manifest["package_release"]}' != version or
            manifest.get("pinned_remote_relays") is not True):
        sys.exit("The signed build metadata does not match this portable release.")
    libc = os.confstr("CS_GNU_LIBC_VERSION") or ""
    needed = manifest["elf_glibc_minimum"]
    if (not libc.startswith("glibc ") or
            tuple(map(int, libc[6:].split("."))) < tuple(map(int, needed.split(".")))):
        sys.exit("This portable release requires glibc " + needed + " or newer.")
    check_startup(stage)
    # Use the channel, publisher and revision chosen by the verified install,
    # never values supplied to the launcher by a caller or a later download.
    scope = "preview" if sys.argv[5].startswith("preview-") else "stable"
    record = f"{scope}-x86_64-{sys.argv[6]}.through"
    guard = sys.argv[7] + """

import fcntl, sys

record, installed, expected, base, data, *options = sys.argv[1:]
try:
    if os.path.basename(base) != expected:
        sys.exit("Launch the installed version with current/start.")
    state = os.environ.get("XDG_STATE_HOME") or os.path.join(os.environ["HOME"], ".local/state")
    if not os.path.isabs(state):
        raise ValueError
    directory = os.path.join(state, "wobbegong-installer")
    # Hold the shared notice lock through exec. The profile lock on fd 9
    # stays open for the running app, but this descriptor closes on exec.
    lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    floor = previous_pause(directory, record, lock)
    if floor and version(installed) <= version(floor):
        sys.exit(f"Portable updates paused through {floor}. Keep your data and install a newer signed revision.")
except (OSError, ValueError, KeyError):
    sys.exit("Cannot check saved portable withdrawals. Wait for setup to finish and check your private installer state directory.")
program = os.path.join(base, "wobbegong")
try:
    os.execv(program, [program, "--data-dir", data, "--ui-port", "0", "--allow-pinned-remote-relays", *options])
except OSError:
    sys.exit("Cannot open the installed portable desktop. Check the installation and required libraries.")
"""
    command = shlex.join(["python3", "-I", "-c", guard, record, version, sys.argv[5] + version])
    (stage / "start").write_text("""#!/bin/sh
set -eu
umask 077
case "$#:${1:-}" in 0:|1:--no-open) ;; *) echo 'Use start or start --no-open.' >&2; exit 1 ;; esac
script=$(readlink -f -- "$0") || exit 1
base=$(dirname -- "$script")
data=$(dirname -- "$base")/data
for dir in "$base" "$base/.." "$data"; do
    [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$(stat -c '%u:%a' -- "$dir")" = "$(id -u):700" ] ||
        { echo 'The portable desktop needs its original private folders.' >&2; exit 1; }
done
exec 9<"$base/.."
flock -sn 9 || { echo 'Wait for portable setup to finish.' >&2; exit 1; }
[ "$base" = "$(readlink -f -- "$base/../current")" ] ||
    { echo 'Launch the installed version with current/start.' >&2; exit 1; }
unset WBG_DATA_DIR
exec """ + command + """ "$base" "$data" "$@"
""")
    (stage / "start").chmod(0o700)


def install():
    requested = release_number(version)
    if requested < (0, 1, 3, 1):
        sys.exit("Choose a portable release from 0.1.3-1 onward.")
    current = root / "current"
    data = root / "data"
    prefix = sys.argv[5]
    offline = sys.argv[4] == "--portable-offline"
    if not offline:
        root.mkdir(mode=0o700, exist_ok=True)
    elif not root.is_dir():
        sys.exit("Offline updates require an existing portable installation.")
    require_private(root)
    lock = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Close the portable desktop or wait for the other installer, then retry.")
    if current.is_symlink():
        previous = os.readlink(current)
        if not previous.startswith(prefix):
            sys.exit("Portable channel or publisher mismatch. Use a separate directory and profile.")
        installed = release_number(previous.removeprefix(prefix))
        require_private(root / previous)
        require_private(data)
        if requested == installed:
            sys.exit("Already installed. Reopen with current/start in your portable folder.")
        if requested < installed:
            sys.exit("Portable downgrades are disabled.")
    elif offline:
        sys.exit("Offline updates require an existing portable installation.")
    elif any(root.iterdir()):
        sys.exit("Choose a new folder or an existing portable installation.")
    release = root / (prefix + version)
    with tempfile.TemporaryDirectory(dir=root) as directory:
        pending = Path(directory)
        stage = pending / "release"
        stage.mkdir(0o700)
        unpack(stage)
        # Persist the files before making any version visible through current.
        for item in stage.iterdir():
            with item.open("rb") as stored:
                os.fsync(stored.fileno())
        staged = os.open(stage, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(staged)
        finally:
            os.close(staged)
        (pending / "current").symlink_to(release.name)
        if not current.is_symlink():
            data.mkdir(0o700)
        elif os.path.lexists(release):
            # A previous switch may have stopped between the two renames.
            # Preserve the inactive tree and never run anything from it.
            require_private(release)
            saved = Path(tempfile.mkdtemp(prefix="interrupted-", dir=root))
            release.rename(saved / release.name)
            print("An inactive version was kept in " + saved.name + "/ for inspection.")
        stage.rename(release)
        os.fsync(lock)
        (pending / "current").replace(current)
        os.fsync(lock)
    print("Portable desktop installed. Start it with current/start in your chosen folder.")
    print("Keep data/ private and in place. Updates are manual. No system package or service changed.")


try:
    install()
except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
    sys.exit(f"Could not install the portable release ({type(error).__name__}). Check permissions, space and required libraries.")
PORTABLE
}

# A transfer carries data only. Neither the installer nor the receiving
# machine's trusted keyring is obtained from the removable drive.
offline_files() {
    "$1" InRelease dists/stable/InRelease 262144
    "$1" Packages dists/stable/main/binary-amd64/Packages 1048576
    "$1" Packages.gz dists/stable/main/binary-amd64/Packages.gz 1048576
    "$1" "$deb" "pool/main/w/wobbegong/$deb" 134217728
}

download_offline_file() {
    curl --disable --proto '=https' --tlsv1.2 --max-filesize "$3" -fsSL \
        "$feed/apt/$2" -o "$transfer/$1" || die 'Cannot prepare the current stable APT snapshot. Check the approved version and network.'
}

case "${1:-}" in
    --help|-h)
        cat <<'EOF'
Update an installed Linux package without upgrading other software
  sh install-linux.sh --update-only
  sh install-linux.sh --update-only --auto-updates
  sh install-linux.sh --update-only --ask-updates
  sh install-linux.sh --update-only --manual-updates

Setup and upgrades switch existing installations to Automatic. It updates
only Wobbegong every 15 minutes, without a terminal or recurring password.
Updates restart running clients and routers. The vault locks and calls end.
Explicit Ask first and Manual choices apply until the next package upgrade.
Add --unattended when passwordless sudo is already available.

For setup or repair without a system upgrade
  sh install-linux.sh --desktop --wobbegong-only
  sh install-linux.sh --headless --wobbegong-only
  sh install-linux.sh --router --wobbegong-only
  sh install-linux.sh --repair --wobbegong-only

On Arch and Manjaro, press Enter or answer no for Wobbegong alone, y to
upgrade the whole system or q to quit. Portable and offline updates
already target Wobbegong alone.

Fresh desktop setup also tries to install yt-dlp for Play video if your
distribution offers a recent version. Wobbegong-only setup skips this.
EOF
        exit 0 ;;
    --portable|--portable-preview|--prepare-portable|--portable-offline|--check-portable|--check-portable-preview)
        portable_install "$@"
        exit 0 ;;
    --prepare-offline|--offline-update)
        [ "$#" -eq 3 ] || die 'Use --prepare-offline VERSION DIRECTORY or --offline-update VERSION DIRECTORY without other options.'
        PATH=/usr/sbin:/usr/bin:/sbin:/bin
        export PATH
        version=$2
        transfer=$3
        package_version "$version"
        [ -n "$transfer" ] || die 'Choose a transfer directory.'
        check_native_offer "$version"
        deb=wobbegong_${version}_amd64.deb
        if [ "$1" = --prepare-offline ]; then
            mkdir -m 0700 -- "$transfer" || die 'Choose a new directory for this transfer.'
            offline_files download_offline_file
            grep -Fxq "Version: $version" "$transfer/Packages" ||
                die 'This is not the current stable package version. Do not use the incomplete transfer.'
            echo 'Snapshot downloaded. Use the trusted installer and approved version on the other computer to verify and update.'
            exit 0
        fi
        mode=offline
        set -- ;;
esac

for option do
    case "$option" in
        --desktop|--headless|--router|--update-only)
            [ "$role_selected" = no ] || die 'Choose exactly one install role.'
            role_selected=yes
            mode=${option#--} ;;
        --wobbegong-only) limited=yes ;;
        --check-system)
            [ "$#" -eq 1 ] || die 'Use --check-system by itself. It checks the signed system package notice.'
            mode=check-system
            PATH=/usr/sbin:/usr/bin:/sbin:/bin
            LC_ALL=C
            export PATH LC_ALL
            unset DPKG_ROOT DPKG_ADMINDIR
            umask 077 ;;
        --repair)
            case "$*" in
                --repair|'--repair --wobbegong-only'|'--wobbegong-only --repair') ;;
                *) die 'Use --repair by itself or with --wobbegong-only. It keeps your role and update settings.' ;;
            esac
            mode=repair
            update_mode=keep
            PATH=/usr/sbin:/usr/bin:/sbin:/bin
            export PATH ;;
        --auto-updates|--ask-updates|--manual-updates)
            [ "$update_mode" = default ] || die 'Choose only one update preference.'
            case "$option" in
                --auto-updates) update_mode=automatic ;;
                --ask-updates) update_mode=ask ;;
                --manual-updates) update_mode=manual ;;
            esac ;;
        --unattended) unattended=yes ;;
        --accept-system-upgrade) system_upgrade=yes ;;
        *) die 'Unknown option. Choose --desktop, --headless, --router, --update-only, --portable VERSION, --check-system or --repair.' ;;
    esac
done

if [ "$mode" = update-only ]; then
    limited=yes
fi
if [ "$limited" = yes ]; then
    [ "$system_upgrade" = no ] || die 'Cannot combine Wobbegong-only updates with --accept-system-upgrade.'
    [ "$role_selected" = yes ] || [ "$mode" = repair ] ||
        die 'Use --update-only for an existing installation, or add --wobbegong-only to a role or --repair.'
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    LC_ALL=C
    export PATH LC_ALL
    unset DPKG_ROOT DPKG_ADMINDIR APT_CONFIG
fi
if [ "$unattended" = yes ]; then
    [ "$role_selected" = yes ] || die 'Use --unattended with exactly one of --desktop, --headless, --router or --update-only.'
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
elif [ "$system_upgrade" = yes ]; then
    die 'Use --accept-system-upgrade only with --unattended on Arch or Manjaro.'
fi

# Keep authorization noninteractive even on error and rollback. Do not
# disconnect stdin from tee or cmp, which receive repository settings.
run_privileged() {
    # This installer applies the policy after a successful transaction. Keep
    # package hooks quiet during repair, offline installs and explicit choices.
    if [ "$1" = apt-get ] || [ "$1" = pacman ]; then
        if [ "$unattended" = yes ] && [ "$1" = apt-get ]; then
            shift
            if [ "$1" = install ]; then
                set -- --no-remove -o Dpkg::Options::=--force-confold "$@"
            fi
            set -- DEBIAN_FRONTEND=noninteractive apt-get "$@"
        fi
        set -- WBG_INSTALLER_SCHEDULE=1 "$@"
    fi
    if [ "$unattended" = no ]; then
        sudo "$@"
    elif [ "$1" = tee ] || [ "$1" = cmp ]; then
        sudo -n "$@"
    else
        sudo -n "$@" </dev/null
    fi
}

[ "$(id -u)" -ne 0 ] || die 'Run the installer as your login user. It will request sudo for package setup.'
[ "$(uname -m)" = x86_64 ] || die 'This release supports x86-64 Linux.'
[ "$mode" = check-system ] || command -v sudo >/dev/null || die 'The installer requires sudo for package setup.'
. /etc/os-release
case "$ID:${VERSION_ID:-}" in
    ubuntu:24.04|ubuntu:26.04|debian:13) manager=apt ;;
    arch:*|manjaro:*) manager=pacman ;;
    *) die "Unsupported distribution: ${PRETTY_NAME:-$ID}. Use Ubuntu 24.04 or 26.04, Debian 13, Arch Linux, or Manjaro." ;;
esac
if [ "$manager" = pacman ] && [ "$unattended" = yes ] && [ "$system_upgrade" != yes ] && [ "$limited" = no ]; then
    die 'Arch and Manjaro require --accept-system-upgrade to upgrade the entire host without prompting. Use --wobbegong-only to skip the system upgrade.'
elif [ "$manager" != pacman ] && [ "$system_upgrade" = yes ]; then
    die 'Use --accept-system-upgrade only on Arch or Manjaro.'
fi

# Read the package database even when the launcher is damaged. An empty
# revision means there is no installed package. Incomplete dpkg transactions
# must stop setup as well as repair, before launching or restarting anything.
read_installed_version() {
    package_revision=
    case "$manager" in
        apt)
            record=$(dpkg-query -W -f='${db:Status-Status} ${db:Status-Eflag} ${Version}' wobbegong 2>/dev/null) || {
                [ "$?" -eq 1 ] && return 0
                die 'Could not read the dpkg package database. Check dpkg before restarting Wobbegong.'
            }
            case "$record" in
                "installed ok "?*) package_revision=${record#installed ok } ;;
                "config-files ok "*|"not-installed ok "*) return 0 ;;
                *) die 'The Wobbegong package is incomplete or needs attention. Keep running services open. Wait for APT and dpkg to finish, then run dpkg --audit. Resolve package errors before restarting or retrying the installer.' ;;
            esac ;;
        pacman)
            record=$(pacman -Q wobbegong 2>/dev/null) || return 0
            case "$record" in
                "wobbegong "?*) package_revision=${record#wobbegong } ;;
                *) die 'Could not confirm the installed package version. Check pacman before restarting.' ;;
            esac ;;
    esac
    case "$package_revision" in -*|*[[:space:]]*) die 'Could not confirm the installed package version. Check the package before restarting.' ;; esac
}

valid_package_revision() {
    printf '%s\n' "$1" | grep -Eq '^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}-[1-9][0-9]{0,5}$'
}

read_notice_revision() {
    if [ "$manager" = pacman ]; then
        database=/var/lib/pacman
        if [ -f /etc/pacman.conf ]; then
            database=$(pacman-conf DBPath) || die 'Cannot read the pacman database location.'
            case "$database" in /*) ;; *) die 'Cannot determine the pacman database location.' ;; esac
        fi
        [ ! -e "$database/db.lck" ] && [ ! -L "$database/db.lck" ] ||
            notice_failure pacman-busy 'The pacman database is locked. Wait for the package transaction to finish, then check again.'
    fi
    read_installed_version
    [ -n "$package_revision" ] || die 'No installed Wobbegong system package could be confirmed.'
    valid_package_revision "$package_revision" ||
        die 'Unrecognized system package revision. Check the source of this installation.'
}

# This mode compares the local revision only with a signed publisher notice.
# It cannot refresh the package manager, install files or change a service.
if [ "$mode" = check-system ]; then
    read_notice_revision
    version=$package_revision
    index_signer=$publisher
    channel=stable
    require_notice_tool gpg
    pause_dir=${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-installer
    case "$pause_dir" in /*) ;; *) die 'Use an absolute state directory for update notices.' ;; esac
    lock_update_state
    work=$(mktemp -d /tmp/wobbegong-notice.XXXXXXXX)
    trap 'rm -r -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    mkdir -m 0700 "$work/gnupg"
    release_fetch "$feed/wobbegong.gpg" publisher.gpg 262144
    release_fetch "$feed/native/stable/index.json" index.json 2048
    release_fetch "$feed/native/stable/index.json.sig" index.json.sig 65536
    verify_release_signature index.json
    read_notice_revision
    [ "$package_revision" = "$version" ] || die 'The installed revision changed. Check again after the upgrade.'
    check_release_index system
    exit 0
fi

if [ "$manager" = apt ] || [ "$mode" = repair ] || [ "$mode" = update-only ]; then
    read_installed_version
    installed=$package_revision
elif [ "$mode" != offline ]; then
    read_installed_version
    installed=$package_revision
    if [ -n "$installed" ]; then
        valid_package_revision "$installed" ||
            die 'Unrecognized Wobbegong revision. Check the installed package before running setup.'
    else
        # A failed named query alone cannot distinguish an absent package
        # from a broken local database. Require a readable, nonempty list.
        names=$(pacman -Qq 2>/dev/null) &&
            printf '%s\n' "$names" | awk 'NF != 1 || $1 == "wobbegong" { exit 1 }' ||
            die 'Could not confirm a fresh installation. Check the pacman database before running setup.'
        unset names
    fi
fi

install_apt_wobbegong() {
    # A failed transaction can leave the package partially configured.
    run_privileged apt-get "$@" || {
        apt_status=$?
        read_installed_version
        return "$apt_status"
    }
}

stage_offline_file() {
    # Never give a privileged reader a path chosen by the sender. Mirror
    # only bounded regular files under fixed names in a local root-owned tree.
    input=$transfer/$1
    [ -f "$input" ] && [ ! -L "$input" ] || die 'Incomplete transfer. Expected regular files without links.'
    head -c "$(($3 + 1))" <"$input" | run_privileged tee "$mirror/$2" >/dev/null
    run_privileged chmod 0644 "$mirror/$2"
    bytes=$(wc -c <"$mirror/$2")
    [ "$bytes" -gt 0 ] && [ "$bytes" -le "$3" ] || die 'Invalid offline update file size.'
}

offline_update() {
    [ "$manager" = apt ] || die 'Offline snapshots require Ubuntu 24.04, Ubuntu 26.04 or Debian 13. On Arch or Manjaro, use --update-only while online.'
    [ -d "$transfer" ] && [ ! -L "$transfer" ] || die 'Choose the directory containing the offline update.'
    key=/etc/apt/keyrings/wobbegong.gpg
    [ -f "$key" ] && [ ! -L "$key" ] ||
        die 'The installed Wobbegong publisher key is missing. Repair the original installation online.'
    [ -n "$installed" ] || die 'Offline updates require an installed Wobbegong package.'
    dpkg --compare-versions "$version" gt "$installed" ||
        die 'Choose a newer approved version. Offline reinstall and downgrade are disabled.'
    run_privileged /usr/bin/true || die 'Administrator access is required for the offline update.'
    mirror=$(run_privileged mktemp -d /var/tmp/wobbegong-offline.XXXXXXXX)
    trap 'run_privileged rm -r -- "$mirror"' EXIT
    trap 'exit 1' HUP INT TERM
    run_privileged install -d -m 0755 "$mirror/dists/stable/main/binary-amd64" \
        "$mirror/pool/main/w/wobbegong" "$mirror/lists/partial" "$mirror/archives/partial"
    run_privileged chmod 0755 "$mirror"
    offline_files stage_offline_file
    # APT authenticates InRelease, the index and package in sequence. Never
    # reuse cached lists or archives, change configured feeds or fetch by URL.
    printf 'Types: deb\nURIs: file:%s\nSuites: stable\nComponents: main\nArchitectures: amd64\nBy-Hash: no\nSigned-By: %s %s\n' \
        "$mirror" "$key" "$publisher" | run_privileged tee "$mirror/offline.sources" >/dev/null
    run_privileged chmod 0644 "$mirror/offline.sources"
    set -- -o "Dir::Etc::sourcelist=$mirror/offline.sources" -o Dir::Etc::sourceparts=- \
        -o "Dir::State::lists=$mirror/lists" -o "Dir::Cache::archives=$mirror/archives" \
        -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o Acquire::Languages=none \
        -o Acquire::AllowInsecureRepositories=false -o APT::Get::AllowUnauthenticated=false
    run_privileged apt-get "$@" -o APT::Update::Error-Mode=any update ||
        die 'Offline feed verification failed. Obtain a fresh snapshot from the publisher.'
    available=$(apt-cache "$@" madison wobbegong) || die 'Could not read the offline package index.'
    candidate=$(printf '%s\n' "$available" | awk '$1 == "wobbegong" && $2 == "|" { print $3; exit }')
    [ "$candidate" = "$version" ] || die 'The signed index does not match the approved version.'
    install_apt_wobbegong "$@" --only-upgrade --no-remove --no-install-recommends \
        install "wobbegong=$version" || die 'Offline update failed. Check the version, package integrity and installed dependencies.'
    read_installed_version
    [ "$package_revision" = "$version" ] ||
        die 'APT did not install the requested version. Check the installed package before restarting.'
    echo 'Verified offline update installed. Run wbg updates to check which services need a restart.'
}

if [ "$mode" = offline ]; then
    offline_update
    exit 0
fi

for name in wobbegong wbg wbgd; do
    path=$(command -v "$name" || true)
    case "$path" in
        ''|/usr/bin/*|/bin/*) ;;
        *) printf 'An earlier %s command may take precedence. Use /usr/bin/%s for this package.\n' "$name" "$name" ;;
    esac
done
verify_installed_revision() {
    advice='Keep running services open. Check the installed package before restarting.'
    read_installed_version
    current=$package_revision
    [ -n "$current" ] || die "Could not confirm the installed version. $advice"
    if [ -n "$reviewed_offer" ] && [ "$current" != "$reviewed_offer" ]; then
        die "The installed revision does not match the reviewed offer. $advice"
    fi
    case "$manager" in
        apt)
            [ "$current" = "$candidate" ] || die "APT did not install the requested version. $advice" ;;
        pacman)
            if [ "$mode" != repair ] || [ -n "$native_floor" ]; then
                valid_package_revision "$current" || die "Unrecognized installed Wobbegong revision. $advice"
            fi
            if [ -n "$native_floor" ]; then
                order=$(vercmp "$current" "$native_floor") || die "Could not compare pacman versions. $advice"
                [ "$order" = 1 ] || die "The installed revision is in the withdrawn range through $native_floor. $advice"
            fi
            [ -n "$installed" ] || return 0
            order=$(vercmp "$current" "$installed") || die "Could not compare pacman versions. $advice"
            case "$order" in 0|1) ;; *) die "Could not confirm a same-version or newer package. $advice" ;; esac ;;
    esac
}
verify_package_repair() {
    # The transaction has committed. Keep the signed feed available for a retry.
    verify_installed_revision
    for binary in /usr/bin/wobbegong /usr/bin/wbg /usr/bin/wbgd; do
        [ -f "$binary" ] && [ ! -L "$binary" ] && [ -s "$binary" ] && [ -x "$binary" ] ||
            die "Repair did not restore a usable executable at $binary. $advice"
    done
}

# The local desktop can narrow an interactive update to the revision
# confirmed in its terminal. It cannot override a package or notice check.
reviewed_offer=
if [ "$mode" = update-only ]; then
    [ -n "$installed" ] || die 'Update requires an installed public Wobbegong package. Choose an install role for first setup.'
    valid_package_revision "$installed" || die 'Unrecognized Wobbegong revision. Check the installed package before updating.'
    if [ -n "${WBG_REVIEWED_OFFER-}" ]; then
        reviewed_offer=$WBG_REVIEWED_OFFER
        package_version "$reviewed_offer"
        valid_package_revision "$reviewed_offer" && [ "$installed" = "${WBG_REVIEWED_FROM-}" ] ||
            die 'The installed revision or offer changed. Check for updates again.'
    fi
elif [ "$mode" = repair ]; then
    [ -n "$installed" ] || die 'Repair requires an installed public Wobbegong package.'
    printf '%s\n' 'Repair reinstalls the signed Wobbegong package or upgrades it to a newer version.' \
        'It keeps your vault, router settings and update choices. It does not request a Wobbegong restart.'
elif [ "$mode" = desktop ]; then
    [ "$unattended" = yes ] || [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] ||
        die 'Start setup in a graphical session or choose --headless for a server.'
else
    systemctl --user show-environment >/dev/null 2>&1 ||
        die 'Sign in as the service user with a systemd user session, then retry.'
fi
config=${XDG_CONFIG_HOME:-$HOME/.config}/wobbegong
state=${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router
vault_flag=
if [ "$mode" = headless ] && [ -e "$config/headless-vault.path" ]; then
    vault_flag=--service-vault
fi
check_vault() {
    case "$mode" in router|repair|update-only) return 0 ;; esac
    [ -x /usr/bin/wbg ] || return 0
    # Only inspect the selection. Never print a private folder or start a second daemon.
    selection=$(/usr/bin/wbg $vault_flag vault list --selected) ||
        die 'Check /usr/bin/wbg vault list and choose the correct vault before retrying. Use /usr/bin/wbg vault remember DIR for the default.'
    case "$selection" in
        *'"vault_status": "found"'*|*'"vault_status": "missing"'*) ;;
        *) die 'The selected vault is incomplete. Check /usr/bin/wbg vault list before continuing.' ;;
    esac
    if /usr/bin/wbg $vault_flag status >/dev/null 2>&1; then
        if [ "$mode" = headless ] && systemctl --user is-active --quiet wobbegong-headless.service; then
            if [ "$1" = after ]; then
                printf '%s\n' 'The service is running. Restart it when ready to use the update and unlock again.'
            fi
        else
            die "This vault is already open. Close Wobbegong before setup, or use /usr/bin/wbg ${vault_flag:+$vault_flag }ui url and /usr/bin/wbg ${vault_flag:+$vault_flag }ui access-code to pair with the running instance."
        fi
    else
        # A starting daemon can own the lease before its IPC socket is ready.
        # Older packages print the selected directory as a JSON string.
        directory=$(printf '%s\n' "$selection" | awk -F'"' '/^[[:space:]]*"data_dir": "/ {print $4; exit}')
        case "$directory" in
            *'\'*|'') die 'Could not safely check the selected vault path. Close Wobbegong and upgrade with your package manager.' ;;
        esac
        lock=$directory/daemon.lock
        if [ -e "$lock" ] || [ -L "$lock" ]; then
            [ -f "$lock" ] && [ ! -L "$lock" ] && (flock -n 9) 9<"$lock" 2>/dev/null ||
                die 'This vault is busy or its lock is unavailable. Close Wobbegong and retry. Do not delete the lock file.'
        fi
    fi
}
# Use the same address selection at setup and on subsequent service starts.
# No external lookup, no wildcard listener and no automatic public IP.
write_address_resolver() {
    cat >"$work/router-address" <<'RESOLVER'
#!/bin/sh
set -eu
PATH=$PATH:/usr/sbin:/sbin
command -v ip >/dev/null || { echo 'Install iproute2 to find this computer’s addresses.' >&2; exit 1; }
primary=$(ip -4 route show default | awk '$1=="default" { for(i=2;i<NF;i++) if($i=="dev"){print $(i+1);exit} }')
addresses=$(ip -o addr show up scope global)
choices=$(printf '%s\n' "$addresses" | awk -v primary="$primary" -v interface="${WBG_ROUTER_INTERFACE:-}" '
    ($3=="inet" || $3=="inet6") && !/ (tentative|dadfailed|deprecated) / {
        dev=$2; sub(/@.*/, "", dev)
        addr=tolower($4); sub(/\/.*/, "", addr)
        if (dev !~ /^[a-zA-Z0-9_.-]+$/ || addr !~ /^[a-f0-9.:]+$/) next
        local_ip = addr ~ /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|f[cd][0-9a-f][0-9a-f]:)/
        eligible = local_ip && (!interface || dev==interface) && dev !~ /^(docker[0-9]+|virbr|veth|br-|cni|podman|lxcbr)/
        rank = (dev==primary ? 0 : 2) + ($3=="inet" ? 0 : 1)
        if (eligible && (best=="" || rank<score)) { best=addr; score=rank; device=dev }
        row[++n]=addr " " dev " " (local_ip ? "private" : "manual")
    }
    END {
        if(best!="") print best, device, "default"
        for(i=1;i<=n;i++) if(index(row[i], best " " device " ")!=1) print row[i]
    }')
if [ "${1:-}" = list ]; then
    printf '%s\n' "$choices"
    exit 0
fi
# A manually configured router has no WBG_ROUTER_INTERFACE setting.
[ "${WBG_ROUTER_INTERFACE+x}" = x ] || exit 0
address=$(printf '%s\n' "$choices" | awk '$3=="default" {print $1;exit}')
if [ -z "$address" ]; then
    echo 'Waiting for a private network address. The router will retry automatically.' >&2
    exit 1
fi
case "$address" in *:*) address="[$address]" ;; esac
printf 'WBG_ROUTER_LISTEN=%s:19410\n' "$address" >"$RUNTIME_DIRECTORY/listen.env"
RESOLVER
}

choose_listener() {
    write_address_resolver
    attempted=no
    while :; do
        if [ "$unattended" = yes ] && [ "$attempted" = yes ]; then
            die 'Cannot use the recommended listener. Resolve the conflict or run interactive setup to choose another address.'
        fi
        attempted=yes
        choices=$(WBG_ROUTER_INTERFACE= sh "$work/router-address" list) || die 'Could not read this computer’s network addresses.'
        default_ip=$(printf '%s\n' "$choices" | awk '$3=="default" {print $1;exit}')
        if [ "$unattended" = yes ]; then
            listen=
        else
            printf '%s\n' '' 'Which address should people use to reach this computer?' \
                'Choose the local or VPN address of the computer running Wobbegong.' \
                'Your home Wi-Fi router usually has a different address.'
            printf '%s\n' "$choices" | awk 'NF==3 {printf "  %s (%s)%s\n", $1, $2, ($3=="default" ? " [recommended]" : "")}'
            printf '%s\n' 'For example, use 192.168.1.50 or 192.168.1.50:20000 for a different port.'
            if [ -n "$default_ip" ]; then
                printf 'Press Enter for %s on TCP 19410, or type an address: ' "$default_ip"
            else
                printf '%s\n' 'No private LAN address found. Enter will wait for a network and retry automatically.'
                printf 'Type an assigned address or press Enter to wait: '
            fi
            IFS= read -r listen || die 'Router setup cancelled.'
        fi
        automatic_address=no
        if [ -z "$listen" ]; then
            automatic_address=yes
            interface=$(printf '%s\n' "$choices" | awk '$3=="default" {print $2;exit}')
            [ -n "$default_ip" ] || return 0
            listen=$default_ip
        fi
        port=19410
        case "$listen" in
            \[*\]:*) port=${listen##*:}; addr=${listen%:*}; addr=${addr#\[}; addr=${addr%\]} ;;
            \[*\]) addr=${listen#\[}; addr=${addr%\]} ;;
            *:*:*) addr=$listen ;;
            *:*) addr=${listen%:*}; port=${listen##*:} ;;
            *) addr=$listen ;;
        esac
        case "$port" in ''|*[!0-9]*|??????*) port=0 ;; esac
        if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
            echo 'Choose a TCP port from 1 to 65535, for example 19410.' >&2
            continue
        fi
        if [ -r /proc/sys/net/ipv4/ip_unprivileged_port_start ] &&
            [ "$port" -lt "$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start)" ]; then
            echo 'That port requires extra privileges. Try TCP 19410.' >&2
            continue
        fi
        case "$addr" in
            0.0.0.0|::) echo 'That means every network interface. Choose one of this computer’s addresses instead.' >&2; continue ;;
            ''|*[!0-9a-fA-F.:]*) echo 'Choose a numeric address shown above.' >&2; continue ;;
        esac
        kind=$(printf '%s\n' "$choices" | awk -v addr="$addr" '$1==tolower(addr) {print $3;exit}')
        if [ -z "$kind" ]; then
            echo 'This address is not assigned to this computer. Choose an address from the list.' >&2
            continue
        fi
        if [ "$kind" = manual ]; then
            [ "$unattended" = no ] || die 'Unattended setup requires a private address.'
            printf 'This address may be reachable from the internet. Use it only on a trusted network. Continue? [y/N] '
            IFS= read -r answer || die 'Router setup cancelled.'
            case "$answer" in y|Y|yes|YES) ;; *) continue ;; esac
        fi
        case "$addr" in *:*) listen="[$addr]:$port" ;; *) listen=$addr:$port ;; esac
        if command -v ss >/dev/null && ss -H -ltn "sport = :$port" 2>/dev/null |
            awk -v addr="$listen" -v port="$port" '
            $4==addr || $4=="*:" port || $4=="0.0.0.0:" port || $4=="[::]:" port {used=1}
            END {exit !used}'; then
            printf 'TCP port %s is already in use. Try a different port on this computer.\n' "$port" >&2
            continue
        fi
        return 0
    done
}

ask_upstream() {
    while :; do
        printf '%s\n' '' 'Do you already have another Wobbegong router?' \
            'If so, enter its name or IP (for example 192.168.1.60 or mesh.example.org:19410).' \
            'Otherwise, press Enter. This router will wait for people to connect directly.'
        printf 'Other Wobbegong router [Enter to start independently]: '
        IFS= read -r relay || die 'Router setup cancelled.'
        case "$relay" in
            ''|none) relay=none; return ;;
            -*|*[!a-zA-Z0-9_.:@%#\[\]-]*) echo 'Enter a host or IP address without a web link or spaces.' >&2 ;;
            *) return ;;
        esac
    done
}

verify_upstream() {
    while [ "$relay" != none ]; do
        if pin=$(/usr/bin/wbg relay trust "$relay"); then
            relay=$pin
            return 0
        fi
        printf '%s\n' 'Could not confirm another Wobbegong router. Check its address, port and fingerprint.' >&2
        printf 'Retry [r], change address [Enter], start independently [i] or quit [q]? '
        IFS= read -r answer || die 'Router setup cancelled. No router settings saved.'
        case "$answer" in
            r|R) ;;
            i|I) relay=none ;;
            q|Q) die 'No router settings saved.' ;;
            *) ask_upstream ;;
        esac
    done
}

save_router_settings() {
    umask 077
    mkdir -p "$config"
    printf 'WBG_ROUTER_LISTEN=%s\nWBG_ROUTER_BOOTSTRAP=%s\n' "$listen" "$relay" >"$work/router.env"
    if [ "$automatic_address" = yes ]; then
        # systemd reads EnvironmentFile again after ExecStartPre. A startup
        # without a suitable address uses the packaged service's 5s retry.
        printf 'WBG_ROUTER_INTERFACE=%s\n' "$interface" >>"$work/router.env"
        dropin=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/wobbegong-router.service.d
        mkdir -p "$dropin"
        cat >"$work/address.conf" <<'UNIT'
[Service]
RuntimeDirectory=wobbegong-router-address
RuntimeDirectoryMode=0700
EnvironmentFile=-%t/wobbegong-router-address/listen.env
ExecStartPre=/bin/sh "%E/wobbegong/router-address"
UNIT
        (set -C; cat "$work/router-address" >"$config/router-address") ||
            cmp -s "$work/router-address" "$config/router-address" ||
            die 'An existing router address helper needs review. No router settings were replaced.'
        (set -C; cat "$work/address.conf" >"$dropin/20-address.conf") ||
            cmp -s "$work/address.conf" "$dropin/20-address.conf" ||
            die 'An existing router service override needs review. No router settings were replaced.'
    fi
    (set -C; cat "$work/router.env" >"$config/router.env") || die 'Router configuration exists. Retry to keep it.'
}

# Journal only the installer-owned files until the package transaction succeeds.
# The backup is root-owned. Never restore privileged files from the user's workdir.
backup=
rollback=
remember_file() {
    [ ! -L "$1" ] || die "Refusing to replace a link at $1."
    if [ -e "$1" ]; then
        [ -f "$1" ] || die "Expected a regular file at $1."
        if [ -z "$backup" ]; then
            backup=$(run_privileged mktemp -d /var/tmp/wobbegong-feed.XXXXXXXX)
        fi
        run_privileged cp -p -- "$1" "$backup/${1##*/}"
        rollback="$1 $rollback"
    else
        rollback="new:$1 $rollback"
    fi
}

finish_setup() {
    result=$?
    trap - EXIT HUP INT TERM
    failed=no
    for item in $rollback; do
        case "$item" in
            new:*) run_privileged rm -f -- "${item#new:}" || failed=yes ;;
            *) run_privileged cp -p -- "$backup/${item##*/}" "$item" || failed=yes ;;
        esac
    done
    if [ "$failed" = yes ]; then
        printf 'Feed rollback failed. Review the package settings and backup at %s.\n' "$backup" >&2
        result=1
    elif [ -n "$backup" ]; then
        run_privileged rm -r -- "$backup"
    fi
    rm -rf -- "$work"
    exit "$result"
}

commit_feed() {
    rollback=
    # Finish privileged cleanup before launching a long-lived desktop window.
    if [ -n "$backup" ]; then
        run_privileged rm -r -- "$backup"
        backup=
    fi
}

# BEGIN PACKAGE UPDATE POLICY
write_source() {
    if [ "$manager" = apt ]; then
        printf 'Types: deb\nURIs: %s/apt\nSuites: stable\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/wobbegong.gpg\n' "$1"
    else
        printf '[wobbegong]\nSigLevel = Required DatabaseRequired TrustedOnly\nServer = %s/arch/$arch\n' "$1"
    fi
}

matches_file() {
    # Older installs under umask 077 can leave root-only settings. Compare
    # against known public content without displaying an unfamiliar file.
    if [ -r "$1" ]; then
        cmp -s - "$1"
    else
        run_privileged cmp -s - "$1"
    fi
}

apt_updates=/etc/apt/apt.conf.d/52wobbegong-updates
apt_origin='Unattended-Upgrade::Origins-Pattern { "o=Wobbegong,l=Wobbegong,a=stable"; };'
apt_refresh='APT::Periodic::Update-Package-Lists "1";'
apt_upgrade='APT::Periodic::Unattended-Upgrade "1";'
arch_service=/etc/systemd/system/wobbegong-arch-updates.service
arch_timer=/etc/systemd/system/wobbegong-arch-updates.timer

only_service=/etc/systemd/system/wobbegong-only-updates.service
only_timer=/etc/systemd/system/wobbegong-only-updates.timer
mode_file=/etc/wobbegong/update-mode

write_only_service() {
    cat <<'EOF'
[Unit]
Description=Update only Wobbegong from its signed repository
Wants=network-online.target
After=network-online.target
ConditionPathExists=/usr/bin/wobbegong

[Service]
Type=oneshot
EOF
    if [ "$manager" = apt ]; then
        cat <<'EOF'
Environment=DEBIAN_FRONTEND=noninteractive
ExecStart=/usr/bin/apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/wobbegong.sources -o Dir::Etc::sourceparts=- -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= -o APT::Get::List-Cleanup=false -o APT::Update::Error-Mode=any update
ExecStart=/usr/bin/apt-get -o Dir::Etc::sourcelist=/etc/apt/sources.list.d/wobbegong.sources -o Dir::Etc::sourceparts=- -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= --no-remove --no-install-recommends --only-upgrade -y install wobbegong
EOF
    else
        cat <<'EOF'
ExecStart=:/bin/sh -ec 'installed=$(/usr/bin/pacman -Q wobbegong); set -- $installed; test "$#" = 2; test "$1" = wobbegong; exec /usr/bin/pacman --config /etc/pacman.d/wobbegong.conf --arch x86_64 --sync --refresh --needed --noconfirm "wobbegong/wobbegong>=$2"'
EOF
    fi
}

write_only_timer() {
    if [ "${1:-}" = daily ]; then
        cat <<'EOF'
[Unit]
Description=Update only Wobbegong at 04:00 local time

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=30m
EOF
    else
        cat <<'EOF'
[Unit]
Description=Update only Wobbegong every 15 minutes

[Timer]
OnCalendar=*-*-* *:00/15:00
AccuracySec=1s
EOF
    fi
    cat <<'EOF'
Persistent=true

[Install]
WantedBy=timers.target
EOF
}

legacy_only_timer() {
    write_only_timer | grep -Fvx 'AccuracySec=1s' | matches_file "$only_timer" ||
        write_only_timer daily | matches_file "$only_timer" ||
        write_only_timer daily | grep -Fvx 'Persistent=true' | matches_file "$only_timer"
}

write_arch_service() {
    cat <<'EOF'
[Unit]
Description=Apply scheduled pacman system updates
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/pacman -Syu --noconfirm
EOF
}

write_arch_timer() {
    cat <<'EOF'
[Unit]
Description=Apply pacman system updates at 04:00 local time

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=30m

[Install]
WantedBy=timers.target
EOF
}

review_policy() {
    die "Review $1 before changing updates. Setup will not change a linked or customized update policy. Omit update flags and keep your settings to leave it alone."
}

single_file() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %h -- "$1")" = 1 ]
}

policy_present() {
    [ -e "$1" ] || [ -L "$1" ] || return 1
    single_file "$1" || review_policy "$1"
}

no_update_overrides() {
    overrides=$(systemctl --system show --property=DropInPaths --value \
        wobbegong-only-updates.timer wobbegong-only-updates.service) || return 1
    [ -z "$overrides" ]
}

check_update_policy() {
    [ "$update_mode" != keep ] || return 0
    if [ -e /etc/wobbegong ] || [ -L /etc/wobbegong ]; then
        [ -d /etc/wobbegong ] && [ ! -L /etc/wobbegong ] &&
            [ "$(stat -c '%u:%a' /etc/wobbegong)" = 0:755 ] || review_policy /etc/wobbegong
    fi
    if policy_present "$mode_file"; then
        [ "$(stat -c '%u:%a' "$mode_file")" = 0:644 ] || review_policy "$mode_file"
        printf '%s\n' automatic | matches_file "$mode_file" ||
            printf '%s\n' ask | matches_file "$mode_file" ||
            printf '%s\n' manual | matches_file "$mode_file" || review_policy "$mode_file"
    fi
    no_update_overrides || review_policy 'the Wobbegong systemd overrides'
    if policy_present "$only_service"; then
        write_only_service | matches_file "$only_service" || review_policy "$only_service"
    fi
    if policy_present "$only_timer"; then
        write_only_timer | matches_file "$only_timer" || legacy_only_timer || review_policy "$only_timer"
    fi
    if [ "$manager" = apt ]; then
        if policy_present "$apt_updates"; then
            # Older installs also omitted either periodic setting when
            # the system already supplied a schedule.
            printf '%s\n' "$apt_origin" | matches_file "$apt_updates" ||
                printf '%s\n' "$apt_origin" "$apt_refresh" | matches_file "$apt_updates" ||
                printf '%s\n' "$apt_origin" "$apt_upgrade" | matches_file "$apt_updates" ||
                printf '%s\n' "$apt_origin" "$apt_refresh" "$apt_upgrade" | matches_file "$apt_updates" ||
                review_policy "$apt_updates"
        fi
    else
        if policy_present "$arch_service"; then
            write_arch_service | matches_file "$arch_service" || review_policy "$arch_service"
        fi
        if policy_present "$arch_timer"; then
            write_arch_timer | matches_file "$arch_timer" || review_policy "$arch_timer"
        fi
    fi
}

restart_updated_apps() {
    # The package transaction still holds its lock. Queue work in each login,
    # never launch a desktop as root or wait for the new package here.
    for session in /run/user/[0-9]*; do
        [ -d "$session" ] && [ ! -L "$session" ] || continue
        login_uid=${session##*/}
        case "$login_uid" in 0|*[!0-9]*) continue ;; esac
        run_privileged /usr/bin/systemd-run --user --machine="$login_uid@.host" \
            --no-ask-password --no-block --quiet --collect --unit=wobbegong-apply-update \
            /usr/bin/wbg updates apply-upgrade ||
            echo 'Could not queue a Wobbegong restart in a user session. Check wbg updates.' >&2
    done
}

configure_updates() {
    [ "$update_mode" != keep ] || return 0
    check_update_policy
    if [ "$update_mode" = automatic ]; then
        write_only_service | run_privileged tee "$only_service" >/dev/null
        write_only_timer | run_privileged tee "$only_timer" >/dev/null
        run_privileged chmod 0644 "$only_service" "$only_timer"
        run_privileged systemctl daemon-reload
        run_privileged systemctl enable --now wobbegong-only-updates.timer
    elif [ -f "$only_timer" ] || [ -f "$only_service" ]; then
        if [ -f "$only_timer" ]; then
            run_privileged systemctl disable --now wobbegong-only-updates.timer
        fi
        run_privileged rm -f -- "$only_timer" "$only_service"
        run_privileged systemctl daemon-reload
    fi
    if [ "$manager" = apt ]; then
        run_privileged rm -f "$apt_updates"
    elif [ -f "$arch_timer" ]; then
        run_privileged systemctl disable --now wobbegong-arch-updates.timer
    fi
    printf '%s\n' "$update_mode" >"$work/update-mode"
    run_privileged install -D -m 0644 "$work/update-mode" "$mode_file"
    case "$update_mode" in
        automatic)
            echo 'Automatic updates enabled for Wobbegong alone every 15 minutes. Updates restart running apps and lock the vault.'
            restart_updated_apps ;;
        ask) echo 'Wobbegong will ask before installing updates while the app is open.' ;;
        manual) echo 'Manual updates selected. Check for updates in Settings when ready.' ;;
    esac
    echo 'Independent system update jobs are unchanged.'
}

# Native packages also run this block on direct APT and pacman upgrades.
# No package-manager calls here. The transaction already holds its lock.
package_update_policy() {
    [ "${WBG_INSTALLER_SCHEDULE:-}" != 1 ] || return 0
    die() { echo "$1" >&2; exit 1; }
    run_privileged() { "$@"; }
    update_mode=automatic
    if [ "$1" = remove ]; then
        check_update_policy
        if [ -f "$only_timer" ]; then
            systemctl disable --now wobbegong-only-updates.timer
        fi
        rm -f -- "$only_timer" "$only_service" "$mode_file"
        systemctl daemon-reload
        return
    fi
    if [ "$manager" = apt ]; then
        source_file=/etc/apt/sources.list.d/wobbegong.sources
    else
        source_file=/etc/pacman.d/wobbegong.conf
    fi
    single_file "$source_file" &&
        write_source 'https://raw.githubusercontent.com/bouldinnathan/Wobbegong/refs/heads/packages' | matches_file "$source_file" ||
        die 'No matching signed Wobbegong repository. Skipping automatic setup.'
    umask 022
    work=$(mktemp -d /tmp/wobbegong-policy.XXXXXXXX)
    trap 'rm -rf -- "$work"' EXIT
    configure_updates
}
# END PACKAGE UPDATE POLICY

install_source() {
    write_source "$feed" | run_privileged tee "$source_file" >/dev/null
    run_privileged chmod 0644 "$source_file"
}

work=$(mktemp -d)
trap finish_setup EXIT
trap 'exit 1' HUP INT TERM
check_vault before
keep_service=no
if [ "$unattended" = yes ] && [ "$mode" != desktop ] && [ "$mode" != update-only ]; then
    unit=wobbegong-$mode.service
    previous=$(systemctl --user is-enabled "$unit" 2>/dev/null || :)
    case "$previous" in
        masked|masked-runtime) die 'This service is masked. Review its systemd settings before setup.' ;;
        disabled)
            # Both units ship together. A disabled unit can be a new role.
            if { [ "$mode" = router ] && [ -e "$config/router.env" ]; } ||
               { [ "$mode" = headless ] && { [ -e "$config/headless.env" ] || [ -n "$vault_flag" ]; }; }; then
                keep_service=yes
            fi ;;
        enabled|enabled-runtime)
            systemctl --user is-active --quiet "$unit" || keep_service=yes ;;
    esac
fi
router_unit_state=
if [ "$mode" = router ]; then
    if [ ! -e "$config/router.env" ]; then
        printf '%s\n' 'This router starts at boot without an account. It forwards encrypted traffic and holds temporary mail, directory records and media.' \
            'Use a trusted LAN or VPN. Setup leaves firewall rules unchanged.'
        choose_listener
        if [ "$unattended" = yes ]; then
            relay=none
        else
            ask_upstream
        fi
    elif [ -f /usr/lib/systemd/user/wobbegong-router.service ]; then
        # A newly installed unit is also disabled. Check the previous installation
        # before upgrading and keep the state text even when is-enabled exits 1.
        router_unit_state=$(systemctl --user is-enabled wobbegong-router.service 2>/dev/null || :)
    fi
fi

if [ "$limited" = yes ]; then
    echo 'Only the signed Wobbegong repository will be refreshed. Missing system dependencies will stop this transaction.'
    if [ "$manager" = pacman ] && [ "$mode" != update-only ]; then
        echo 'Setup locally signs the Wobbegong publisher key for system-wide package trust.'
    fi
elif [ "$manager" = pacman ]; then
    printf '%s\n' 'A full pacman -Syu upgrade updates the ENTIRE system, including unrelated apps.' \
        'This is a one-time upgrade. No firewall rules will be changed.' \
        'Locally signing the Wobbegong publisher key changes system-wide package trust.' \
        'That trust remains even if the package transaction fails.'
    if [ "$unattended" = no ]; then
        while :; do
            printf 'Upgrade the entire system? [y = full upgrade, N/Enter = Wobbegong only, q = quit] '
            IFS= read -r answer || die 'Setup cancelled. No package changes were made.'
            case "$answer" in
                [yY]|[yY][eE][sS]) break ;;
                ''|[nN]|[nN][oO]|[wW])
                    limited=yes
                    echo 'Continuing with Wobbegong only. Missing system dependencies will stop this transaction.'
                    break ;;
                [qQ]|quit|cancel) die 'Setup cancelled. No package changes were made.' ;;
                *) echo 'Press Enter for Wobbegong only, y for the entire system or q to cancel.' ;;
            esac
        done
    fi
fi
if [ "$update_mode" = default ]; then
    update_mode=automatic
    # A local administrator may have replaced the shipped settings.
    if ! (check_update_policy); then
        echo 'Leaving custom update settings unchanged.'
        update_mode=keep
    fi
fi
check_update_policy
if [ "$mode" != repair ] && [ "$manager" = pacman ] && [ -f "$arch_timer" ] &&
        systemctl is-enabled --quiet wobbegong-arch-updates.timer 2>/dev/null; then
    if [ "$update_mode" = keep ]; then
        echo 'The existing full-system timer is still enabled. Use --update-only --auto-updates to switch it to Wobbegong alone.'
    else
        echo 'This choice replaces the previous Wobbegong full-system timer. Other system update jobs are unchanged.'
    fi
fi

# sudo-rs can require interaction for -v even when the user may run
# commands without a password. Check an actual harmless command instead.
run_privileged /usr/bin/true || die 'Administrator access is required. No package settings were changed.'
case "$manager" in
    apt) source_file=/etc/apt/sources.list.d/wobbegong.sources ;;
    pacman) source_file=/etc/pacman.d/wobbegong.conf ;;
esac
previous_feed=https://raw.githubusercontent.com/bouldinnathan/wobbegong-releases/refs/heads/packages
if [ "$mode" = update-only ]; then
    [ -f "$source_file" ] && [ ! -L "$source_file" ] && write_source "$feed" | matches_file "$source_file" ||
        die "Expected the current Wobbegong repository in $source_file. Check this file or run --repair --wobbegong-only to restore the signed feed."
elif [ -e "$source_file" ]; then
    [ -f "$source_file" ] && [ ! -L "$source_file" ] ||
        die "Review $source_file before retrying."
    write_source "$feed" | matches_file "$source_file" ||
        write_source "$previous_feed" | matches_file "$source_file" ||
        printf '%s\n' '# Wobbegong setup interrupted. Rerun its installer to enable.' | matches_file "$source_file" ||
        die "Review $source_file. Setup will not replace a customized repository file."
fi
# An update reuses the configured trust and never rewrites the system feed.
configure_feed() {
    remember_file "$source_file"
    if [ "$manager" = apt ] && ! command -v gpg >/dev/null; then
        [ "$limited" = no ] || die 'Install GnuPG before limited setup. No system packages were updated.'
        # The retired repository must not block installation of GnuPG.
        if [ -f "$source_file" ]; then run_privileged rm -- "$source_file"; fi
        run_privileged apt-get update
        run_privileged apt-get install -y --no-remove gpg
    fi
    curl --proto '=https' --tlsv1.2 -fsSL "$feed/wobbegong.gpg" -o "$work/publisher.gpg"
    mkdir -m 0700 "$work/gnupg"
    gpg --homedir "$work/gnupg" --batch --with-colons --show-keys "$work/publisher.gpg" >"$work/publisher.info"
    fingerprint=$(awk -F: '$1 == "pub" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }' "$work/publisher.info")
    [ "$fingerprint" = "$publisher" ] || die 'The package publisher key did not match.'

    if [ "$manager" = apt ]; then
        remember_file /etc/apt/keyrings/wobbegong.gpg
        run_privileged install -D -m 0644 "$work/publisher.gpg" /etc/apt/keyrings/wobbegong.gpg
        install_source
    else
        if ! run_privileged pacman-key --list-keys "$publisher" >/dev/null 2>&1; then
            run_privileged pacman-key --add "$work/publisher.gpg"
        fi
        run_privileged pacman-key --lsign-key "$publisher"
        install_source
        if ! grep -Fxq 'Include = /etc/pacman.d/wobbegong.conf' /etc/pacman.conf; then
            remember_file /etc/pacman.conf
            printf '\nInclude = /etc/pacman.d/wobbegong.conf\n' | run_privileged tee -a /etc/pacman.conf >/dev/null
        fi
    fi
}
if [ "$mode" != update-only ]; then configure_feed; fi

if [ "$manager" = apt ]; then
    set -- -o "Dir::Etc::sourcelist=$source_file" -o Dir::Etc::sourceparts=-
    if [ "$mode" = repair ] || [ "$limited" = yes ]; then
        # Refresh only the signed feed without removing unrelated package lists.
        run_privileged apt-get -o APT::Update::Error-Mode=any -o APT::Get::List-Cleanup=false "$@" update ||
            die 'Could not refresh the Wobbegong feed. Check connectivity and retry.'
    else
        run_privileged apt-get -o APT::Update::Error-Mode=any update ||
            die 'Could not refresh APT. Check connectivity and rerun setup.'
    fi
    # APT can report success for an installed package after its offer was
    # withdrawn. Read only the publisher's refreshed lists, without a shared cache.
    available=$(apt-cache "$@" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= madison wobbegong) ||
        die 'Could not read the signed Wobbegong package index.'
    candidate=$(printf '%s\n' "$available" | awk '$1 == "wobbegong" && $2 == "|" && $4 == "|" { print $3; exit }')
    valid_package_revision "$candidate" ||
        die 'No valid Wobbegong offer in the signed feed. Keep your data and check the publisher’s security advisory.'
    check_native_offer "$candidate"
    if [ -n "$reviewed_offer" ] && [ "$candidate" != "$reviewed_offer" ]; then
        die 'The signed feed no longer matches the reviewed offer. Check for updates again.'
    fi
    if [ -n "$installed" ]; then
        dpkg --compare-versions "$candidate" ge "$installed" ||
            die 'The signed feed has no current or newer Wobbegong package. Keep the installed version and check the publisher’s security advisory.'
    fi
    if [ "$limited" = yes ]; then
        set -- --no-remove --no-install-recommends "$@" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=
        case "$mode" in
            update-only) set -- --only-upgrade "$@" ;;
            repair) set -- --reinstall "$@" ;;
        esac
        install_apt_wobbegong install -y "$@" "wobbegong=$candidate" ||
            die 'Wobbegong-only transaction failed. Check signatures and installed dependencies. No full upgrade was attempted.'
        if [ "$mode" != repair ]; then verify_installed_revision; fi
    elif [ "$mode" = repair ]; then
        install_apt_wobbegong install -y --no-remove --reinstall "$@" "wobbegong=$candidate"
    else
        # Keep normal distribution sources available for dependencies.
        install_apt_wobbegong install -y "wobbegong=$candidate"
        read_installed_version
        [ "$package_revision" = "$candidate" ] ||
            die 'APT did not install the offered Wobbegong revision. Check APT before restarting Wobbegong.'
    fi
else
    # --needed skips an equal version but an explicit target can downgrade.
    # Keep the stronger of the installed version and the signed withdrawal
    # in the same transaction that refreshes the selected databases.
    check_native_offer "$reviewed_offer"
    constraint=
    if [ -n "$installed" ]; then constraint=">=$installed"; fi
    if [ -n "$native_floor" ]; then
        order=-1
        if [ -n "$installed" ]; then
            order=$(vercmp "$installed" "$native_floor") || die 'Could not compare pacman versions.'
        fi
        case "$order" in
            1) ;;
            0|-1) constraint=">$native_floor" ;;
            *) die 'Could not compare pacman versions.' ;;
        esac
        printf 'The publisher has withdrawn system packages through %s. A newer revision is required.\n' "$native_floor"
    fi
    if [ -n "$reviewed_offer" ]; then
        [ "$(vercmp "$reviewed_offer" "$installed")" = 1 ] ||
            die 'The reviewed offer must be a newer revision. Check for updates again.'
        constraint="=$reviewed_offer"
    fi
    set -- "wobbegong/wobbegong$constraint"
    if [ "$mode" != repair ]; then set -- --needed "$@"; fi
    if [ "$unattended" = yes ]; then set -- --noconfirm "$@"; fi
    if [ "$limited" = yes ]; then
        # The installer-owned include is a complete single-repo config. Never
        # refresh distribution databases without upgrading the distribution.
        run_privileged pacman --config "$source_file" --arch x86_64 --sync --refresh "$@" ||
            die 'Wobbegong-only transaction failed. Check signatures and installed dependencies. No full upgrade was attempted.'
    elif ! run_privileged pacman -Syu "$@"; then
        if [ -n "$native_floor" ]; then
            die "Full upgrade did not complete. Confirm the signed feed offers a revision above $native_floor and retry setup."
        fi
        die 'Upgrade interrupted. Finish a full system upgrade before installing packages.'
    fi
    if [ "$mode" != repair ]; then verify_installed_revision; fi
fi
commit_feed

configure_updates

# Keep optional media tools out of the Wobbegong transaction. A failed helper
# install must never roll back a working desktop or change an update's scope.
setup_video_helper() {
    [ -z "$installed" ] || return 0
    for helper in /usr/bin/yt-dlp /usr/local/bin/yt-dlp "$HOME/.local/bin/yt-dlp"; do
        [ ! -x "$helper" ] || return 0
    done
    [ "$limited" = no ] || return 1
    echo 'Checking for the optional yt-dlp package for Play video.'
    if [ "$manager" = pacman ]; then
        # A full upgrade just refreshed the distribution database.
        run_privileged pacman -S --needed --noconfirm 'extra/yt-dlp>=2025.11.12'
    else
        # Older distributions may offer only versions without JS runtime support.
        set -- --no-remove --no-install-recommends -y satisfy 'yt-dlp (>= 2025.11.12)'
        runtime='nodejs (>= 22) | deno (>= 2.3)'
        if apt-get -s "$@" "$runtime" >/dev/null 2>&1; then
            set -- "$@" "$runtime"
        elif ! apt-get -s "$@" >/dev/null 2>&1; then
            return 1
        fi
        run_privileged apt-get "$@"
    fi
}

# Do not let the desktop or a long-running service inherit the notice lock.
if [ "$native_state_locked" = yes ]; then exec 9<&-; fi
if [ "$keep_service" = yes ]; then
    systemctl --user daemon-reload
    printf 'Package installed. Kept the existing stopped or disabled state of %s.\n' "$unit"
    exit 0
fi
check_vault after
case "$mode" in
    update-only)
        echo "Wobbegong $current is installed."
        if [ "$update_mode" != automatic ]; then
            echo 'Restart running Wobbegong processes when ready.'
        fi ;;
    repair)
        verify_package_repair
        printf '%s\n' 'Package repair complete. Restart Wobbegong when ready to use the installed files.' \
            'For a headless or router service, run systemctl --user daemon-reload before restarting the service manually.' ;;
    desktop)
        setup_video_helper ||
            echo 'Optional video download skipped. Install a recent yt-dlp for Play video, or choose Open local copy.' >&2
        if [ "$unattended" = yes ]; then
            echo 'Desktop installed. Open Wobbegong from the application menu when ready.'
            exit 0
        fi
        printf '%s\n' 'If no window opens, keep this terminal open. In another terminal run:' \
            '/usr/bin/wbg ui url' 'Open that URL in a local browser, then run:' '/usr/bin/wbg ui access-code'
        # Match fixed menu lines only. Never retry a rejected launch with
        # a legacy command that skips the package activation check.
        menu=/usr/share/applications/org.wobbegong.Wobbegong.desktop
        if grep -Fxq 'Exec=/usr/bin/wbg desktop' "$menu" 2>/dev/null; then
            /usr/bin/wbg desktop
        elif grep -Fxq 'Exec=/usr/bin/wobbegong --allow-pinned-remote-relays' "$menu" 2>/dev/null; then
            /usr/bin/wobbegong --allow-pinned-remote-relays
        else
            # Older packages predate the distinction between a nearby
            # suggestion and an approved pin.
            /usr/bin/wobbegong --allow-pinned-remote-relays --no-relay-discovery
        fi
        ;;
    headless)
        run_privileged loginctl enable-linger "$(id -un)"
        systemctl --user daemon-reload
        systemctl --user enable --now wobbegong-headless.service
        # A failed ExecCondition can skip the start without failing enable.
        systemctl --user is-active --quiet wobbegong-headless.service ||
            die 'Headless service is not running. Check wbg updates and systemctl --user status wobbegong-headless.service before retrying.'
        /usr/bin/wbg $vault_flag ui url ||
            die 'Check systemctl --user status wobbegong-headless.service and the selected vault, then retry.'
        printf 'As this user, run /usr/bin/wbg %sui access-code for a one-use browser code.\n' "${vault_flag:+$vault_flag }"
        ;;
    router)
        if [ ! -e "$config/router.env" ]; then
            verify_upstream
            if [ -n "$listen" ]; then
                /usr/bin/wbgd --managed-router --relay --allow-pinned-remote-relays \
                    --check-router-config --data-dir "$state" --listen-addr "$listen" --bootstrap-relay "$relay"
            fi
            save_router_settings
        else
            printf '%s\n' 'Keeping the existing router settings, upstream and identity.'
        fi
        printf '%s\n' 'Media defaults to 64 MiB and 24 hours per copy. Saved limits take priority.' \
            'At startup, the router uses local link speed and power unless you saved limits.' \
            'Forwarding and serving stored data each get 128–1024 KiB/s (128 on battery, 256 when unknown).' \
            'New copies must leave 256 MiB free plus room for database writes.' \
            'Low or unknown free space pauses new copies without deleting existing ones.' \
            'Open Wobbegong Router Settings or run wbg router settings. Review limits with wbg router limits.' \
            'Choose limits to adjust usage, pause to stop new media copies, or off to stop the router and disable startup.'
        if [ "$router_unit_state" = disabled ]; then
            systemctl --user daemon-reload
            printf '%s\n' 'Your Wobbegong router remains disabled. Setup did not start it.'
            exit 0
        fi
        run_privileged loginctl enable-linger "$(id -un)"
        systemctl --user daemon-reload
        if [ "${automatic_address:-no}" = yes ] && [ -z "${listen:-}" ]; then
            systemctl --user enable --now --no-block wobbegong-router.service
            printf '%s\n' 'Router startup requested. No private network address was available during setup.' \
                'Check wbg updates and systemctl --user status wobbegong-router.service before sharing an address.'
            exit 0
        fi
        systemctl --user enable --now wobbegong-router.service ||
            die 'Could not start the router. Check the address and port with systemctl --user status wobbegong-router.service'
        systemctl --user is-active --quiet wobbegong-router.service ||
            die 'Router is not running. Check wbg updates and systemctl --user status wobbegong-router.service before retrying.'
        printf '%s\n' 'Router listening. Share this address and fingerprint with people you trust:'
        /usr/bin/wbg --data-dir "$state" relay fingerprint
        if grep -qx 'WBG_ROUTER_BOOTSTRAP=none' "$config/router.env"; then
            printf '%s\n' 'Running independently. Other devices can connect directly using the address above.' \
                'This router does not search for other networks. To connect another router later, see:' \
                'https://github.com/bouldinnathan/Wobbegong/blob/main/packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#set-up-a-router'
        else
            # Keep peer fingerprints and unrelated incoming links out of the setup summary.
            links=$(/usr/bin/wbg --data-dir "$state" router links) || links=
            summary=$(printf '%s\n' "$links" | awk '
                /^Waiting for the pinned upstream\./ {print "Still connecting to the other router. This router retries automatically."}
                /^The mesh policy blocks the pinned upstream\./ {print}
                $3 == "outgoing" && $4 == "connected" && NF > 4 {
                    address=$1
                    $1=$2=$3=$4=""
                    sub(/^ +/, "")
                    print "Connected to " address " · " $0
                }')
            printf '%s\n' "${summary:-Could not confirm the upstream connection or return forwarding.}"
            case "$summary" in
                *'ask the upstream operator to approve'*|*'Still connecting to the other router.'*)
                    printf '%s\n' 'For replies, share this router’s fingerprint above over a trusted channel.' \
                        'The upstream operator should run wbg router links, compare the incoming fingerprint, then run wbg router approve only for a match.' ;;
            esac
            printf '%s\n' 'Run wbg router links again here to check return forwarding before testing DMs both ways.'
        fi
        printf '%s\n' 'Allow its TCP port only from trusted LAN or VPN peers.' \
            'Listening alone does not mean traffic has been forwarded. To see connections and forwarding counts, run:' \
            '/usr/bin/wbg --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" status'
        ;;
esac
