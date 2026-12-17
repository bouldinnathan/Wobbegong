#!/bin/sh
set -eu

usage() {
    printf '%s\n' 'Usage: ./install.sh [--desktop | --first-desktop | --uninstall | --uninstall-service | --headless-service [--data-dir ABSOLUTE_DIR] | --headless [launcher options]]' \
        'Private router: ./install.sh --router LISTEN_IP:PORT APPROVED_HOST:PORT#KEY' \
        'From a native tools build stage: ./install.sh [--native-profile-tools | --native-recovery-tools] [--uninstall]' >&2
    exit 2
}
if [ "${1:-}" = "--router" ]; then
    shift
    [ "$#" -eq 2 ] || usage
    exec /bin/sh "$(dirname -- "$0")/install-router.sh" "$@"
fi
previous_programs=
case "${1:-}" in
    --native-profile-tools|--native-recovery-tools)
        programs='wobbegong-native-profile-launcher wobbegong-encrypted-profile-client wobbegong-device-recovery'
        if [ "$1" = "--native-profile-tools" ]; then
            previous_programs=$programs
            programs="$programs wobbegong-authentication-ceremony-host wobbegong-authentication-prompt wobbegong-native-authentication-worker wobbegong-client-exec-evidence wobbegong-native-attempt-service"
        fi
        shift
        prefix="${WBG_NATIVE_RECOVERY_PREFIX:-$HOME/.local/wobbegong-native-recovery}"
        prefix_variable=WBG_NATIVE_RECOVERY_PREFIX
        case "$#:${1:-}" in 0:|1:--uninstall) ;; *) usage ;; esac
        ;;
    *)
        programs='wobbegong wbgd wbg'
        prefix="${WBG_INSTALL_PREFIX:-$HOME/.local/wobbegong-secure-private}"
        prefix_variable=WBG_INSTALL_PREFIX
        ;;
esac

mode=${1:-}
service_vault=
case "$#:$mode" in
    0:|1:--desktop|1:--first-desktop|1:--uninstall|1:--uninstall-service|1:--headless-service) ;;
    3:--headless-service)
        [ "$2" = "--data-dir" ] || usage
        case "$3" in /*) service_vault=$3 ;; *) usage ;; esac
        ;;
    *:--headless) shift ;;
    *) usage ;;
esac

prefix="${prefix%/}"
case "$prefix" in
    /*) ;;
    *) printf '%s must be an absolute path.\n' "$prefix_variable" >&2; exit 1 ;;
esac

manage_programs() {
    if ! command -v python3 >/dev/null 2>&1; then
        printf '%s\n' 'Reinstalling or removing the programs requires Python 3.' >&2
        return 1
    fi
    python3 - "$prefix" "$programs" "$previous_programs" "$@" <<'PY'
import ctypes
import os
from pathlib import Path
import sys
import tempfile

destination = Path(sys.argv[1])
layouts = {frozenset(sys.argv[2].split())}
if sys.argv[3]:
    layouts.add(frozenset(sys.argv[3].split()))
operation = sys.argv[4]


def require_program_directory(path):
    bin_dir = path / "bin"
    if (
        path.is_symlink()
        or not path.is_dir()
        or {entry.name for entry in path.iterdir()} != {"bin"}
        or bin_dir.is_symlink()
        or not bin_dir.is_dir()
    ):
        raise ValueError("Choose the Wobbegong program-only directory.")
    names = frozenset(entry.name for entry in bin_dir.iterdir())
    if names not in layouts or any((bin_dir / name).is_symlink() or not (bin_dir / name).is_file() for name in names):
        raise ValueError("Choose the Wobbegong program-only directory.")
    return names


def replace_programs(stage):
    # Exchange the complete directories on Linux so an interrupted reinstall
    # leaves a complete build at the documented launch path.
    exchange = ctypes.CDLL(None, use_errno=True).renameat2
    exchange.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    exchange.restype = ctypes.c_int
    at_fdcwd, rename_exchange = -100, 2
    if exchange(at_fdcwd, os.fsencode(stage), at_fdcwd, os.fsencode(destination), rename_exchange):
        raise OSError(os.strerror(ctypes.get_errno()))


def remove_programs():
    staging = Path(tempfile.mkdtemp(prefix=".wobbegong-remove.", dir=destination.parent))
    parked = staging / "programs"
    try:
        destination.rename(parked)
    except OSError:
        staging.rmdir()
        raise

    # Recheck the layout after the move and never remove recursively.
    try:
        for name in require_program_directory(parked):
            (parked / "bin" / name).unlink()
        (parked / "bin").rmdir()
        parked.rmdir()
        staging.rmdir()
    except (OSError, ValueError) as err:
        raise OSError(f"check the removal staging directory {staging}: {err}") from err


try:
    if operation in ("check", "remove"):
        try:
            destination.lstat()
        except FileNotFoundError:
            if operation == "remove":
                print("Wobbegong programs are already removed.")
            sys.exit(0)
        require_program_directory(destination)
        if operation == "remove":
            remove_programs()
            print("Wobbegong programs removed. The vault stays in its data directory.")
    else:
        require_program_directory(destination)
        replace_programs(Path(sys.argv[5]))
except (AttributeError, OSError, ValueError) as err:
    sys.exit(f"Could not {operation} Wobbegong programs: {err}")
PY
}

parent=$(dirname -- "$prefix")
lock_program_directory() {
    if ! command -v flock >/dev/null 2>&1; then
        printf '%s\n' 'Managing the Wobbegong program directory requires flock.' >&2
        exit 1
    fi
    exec 9< "$parent"
    if ! flock -n 9; then
        printf '%s\n' 'Another installer is using this program directory. Wait for it to finish.' >&2
        exit 1
    fi
}

if [ "$mode" = "--uninstall" ]; then
    if [ -d "$parent" ]; then lock_program_directory; fi
    manage_programs remove
    exit
fi

install_origin=$(pwd -P)
cd -- "$(dirname -- "$0")"
mkdir -p -- "$parent"
lock_program_directory
if [ "$mode" = "--first-desktop" ]; then
    if [ -e "$prefix" ] || [ -L "$prefix" ] ||
       [ -e "$HOME/.config/wobbegong/test-package-revocation-policy.v1.json" ] ||
       [ -e "$HOME/.config/wobbegong/test-package-revocations.krl" ]; then
        printf '%s\n' 'Use the verified package workflow for an existing installation or revocation policy.' >&2
        exit 1
    fi
    mode=--desktop
fi
check_service_unit() {
    unit_action=keep
    if [ ! -e "$unit_path" ] && [ ! -L "$unit_path" ]; then
        unit_action=install
        return
    fi
    if [ -f "$unit_path" ] && [ ! -L "$unit_path" ]; then
        if cmp -s -- "$unit" "$unit_path"; then
            return
        fi
        unit_checksum=$(sha256sum < "$unit_path")
        case "${unit_checksum%% *}:$mode" in
            # Earlier archive units and the exact units from the old README.
            dab2cfa1080b9c65cc027a586cc4ab3f901b4f63bc71b389b8ac1c90f4e157f0:*|\
            3be32ea756388ed09319ecb30ec5b4ded646fb8cfc043912bca3d7ed89155ee0:*|\
            56d583eb88f0c154d05cbf9cb7ba7aaa31a8682ecc564988cf2786b9d31c72e3:--headless-service|\
            c3cc7f72e514f178f40fd995bc531cb8ae0b3ebd56c942cbf8fb62b20ee9775f:--headless-service|\
            697800d2c3878f6c61dc844e25f3f896443aa5ebdee56be36a67827f30deb384:--headless-service|\
            46b235322a086e2890e7d7c4b99abceb160ff968548ffecbbf936802bf0c6fb7:--headless-service|\
            84389dc8c2fbfd070a3a4fceb4380c2dfb27fefc09ccbd90140e418ab0eda248:--headless-service)
                unit_action=upgrade
                return ;;
        esac
    fi
    printf '%s\n' 'The existing Wobbegong user service file differs from this archive. Manage that service separately.' >&2
    exit 1
}

check_vault_selection_file() {
    if [ -L "$vault_file" ] || { [ -e "$vault_file" ] && [ ! -f "$vault_file" ]; }; then
        printf '%s\n' 'The service vault selection file must be a regular file.' >&2
        exit 1
    fi
}

remove_service_unit() {
    if [ "$unit_action" = install ]; then
        return
    fi
    drop_ins=$(systemctl --user show --property=DropInPaths --value "$unit")
    if [ -n "$drop_ins" ]; then
        printf '%s\n' 'The Wobbegong user service has drop-in overrides. Manage that service separately.' >&2
        exit 1
    fi
    systemctl --user disable --now "$unit"
    check_service_unit
    # Keep the exact file recoverable until the manager accepts its removal.
    removal_dir=$(mktemp -d "$unit_dir/.wobbegong-service-remove.XXXXXXXX")
    if ! mv -T -- "$unit_path" "$removal_dir/$unit"; then
        rmdir -- "$removal_dir"
        exit 1
    fi
    if ! systemctl --user daemon-reload; then
        if mv -T -n -- "$removal_dir/$unit" "$unit_path" && [ ! -e "$removal_dir/$unit" ]; then
            rmdir -- "$removal_dir"
            printf '%s\n' 'Could not reload systemd. The disabled service file was restored so removal can be retried.' >&2
        else
            printf 'Could not reload systemd. The old service file is at %s.\n' "$removal_dir/$unit" >&2
        fi
        exit 1
    fi
    rm -- "$removal_dir/$unit"
    rmdir -- "$removal_dir"
}

if [ "$mode" = "--headless-service" ] || [ "$mode" = "--uninstall-service" ]; then
    unit=wobbegong-headless.service
    unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
    unit_path="$unit_dir/$unit"
    startup_link="$unit_dir/default.target.wants/$unit"
    vault_file="${XDG_CONFIG_HOME:-$HOME/.config}/wobbegong/headless-vault.path"
    if [ "$prefix" != "$HOME/.local/wobbegong-secure-private" ]; then
        printf '%s\n' 'The bundled user service uses the default program path. Unset WBG_INSTALL_PREFIX or configure the service separately.' >&2
        exit 1
    fi
    if [ ! -f "$unit" ]; then
        printf '%s\n' 'This archive is missing its systemd user service file.' >&2
        exit 1
    fi
    check_service_unit
    if [ "$mode" = "--headless-service" ]; then check_vault_selection_file; fi
    if ! loaded_unit=$(systemctl --user show --property=FragmentPath --value "$unit"); then
        printf '%s\n' 'Managing the headless service requires a running systemd user session.' >&2
        exit 1
    fi
    if [ -n "$loaded_unit" ] && [ ! "$loaded_unit" -ef "$unit_path" ]; then
        printf '%s\n' 'The systemd user session already has a Wobbegong service from another location. Manage that service separately.' >&2
        exit 1
    fi
    if [ "$mode" = "--uninstall-service" ]; then
        manage_programs check
        remove_service_unit
        manage_programs remove
        printf '%s\n' 'Wobbegong user service removed. Your vault and vault selection are kept.'
        exit
    fi
    prior_state=$(systemctl --user show --property=ActiveState --value "$unit")
    case "$prior_state" in
        active|inactive|failed) ;;
        *) printf '%s\n' 'Wait for the Wobbegong service to finish starting or stopping before installing.' >&2; exit 1 ;;
    esac
fi

checksums=$(cat SHA256SUMS)
if ! printf '%s\n' "$checksums" | awk -v programs="$programs" '
    BEGIN {
        required_count = split(programs, names)
        for (i in names) required["bin/" names[i]] = 1
    }
    length($1) == 64 && $1 ~ /^[0-9a-f]+$/ && NF == 2 &&
        ($2 in required) {
        if (seen[$2]++) exit 1
        count++
        next
    }
    { exit 1 }
    END { if (count != required_count) exit 1 }
'; then
    printf '%s\n' 'The package must contain one checksum for each program.' >&2
    exit 1
fi

stage=$(mktemp -d "$parent/.wobbegong-install.XXXXXXXX")
program_change=
unit_changed=
vault_changed=
startup_changed=
trial_started=
trial_ready=

restore_file() {
    if [ -n "$2" ]; then
        mv -T -f -- "$2" "$1"
    else
        rm -f -- "$1"
    fi
}

rollback_service() {
    # Detect an unrelated edit made during the install before replacing files.
    [ -d "$prefix" ] && [ ! -L "$prefix" ] && [ ! -L "$prefix/bin" ] || return 1
    printf '%s\n' "$checksums" | (cd -- "$prefix" && sha256sum --strict --check --status -) ||
        return 1
    if [ -n "$unit_changed" ]; then
        [ -f "$unit_path" ] && [ ! -L "$unit_path" ] && cmp -s -- "$unit" "$unit_path" || return 1
    fi
    if [ -n "$vault_changed" ]; then
        [ -f "$vault_file" ] && [ ! -L "$vault_file" ] &&
            printf '%s\n' "$service_vault" | cmp -s -- - "$vault_file" || return 1
    fi
    if [ -n "$startup_changed" ]; then
        [ -L "$startup_link" ] && [ "$(readlink -- "$startup_link")" = "$unit_path" ] || return 1
    fi
    if [ -n "$trial_started" ]; then
        systemctl --user stop "$unit" || return 1
    fi
    if [ -n "$startup_changed" ]; then
        rm -- "$startup_link" || return 1
    fi
    case "$program_change" in
        replace) manage_programs replace "$stage" || return 1 ;;
        install)
            mv -T -n -- "$prefix" "$stage" && [ ! -e "$prefix" ] || return 1 ;;
    esac
    if [ -n "$vault_changed" ]; then
        restore_file "$vault_file" "${vault_backup:-}" || return 1
    fi
    if [ -n "$unit_changed" ]; then
        restore_file "$unit_path" "${unit_backup:-}" || return 1
    fi
    if [ -n "$unit_changed" ] || [ -n "$startup_changed" ]; then
        systemctl --user daemon-reload || return 1
    fi
    if [ -n "$trial_started" ] && [ "$prior_state" = active ]; then
        systemctl --user reset-failed "$unit" &&
            systemctl --user start "$unit" || return 1
    fi
}

cleanup() {
    if [ -n "${unit_stage:-}" ]; then
        rm -f -- "$unit_stage"
    fi
    if [ -n "${vault_stage:-}" ]; then
        rm -f -- "$vault_stage"
    fi
    if [ -n "${unit_backup:-}" ]; then rm -f -- "$unit_backup"; fi
    if [ -n "${vault_backup:-}" ]; then rm -f -- "$vault_backup"; fi
    if [ ! -L "$stage" ] && [ ! -L "$stage/bin" ]; then
        for program in $programs; do rm -f -- "$stage/bin/$program"; done
        rmdir -- "$stage/bin" "$stage" 2>/dev/null || :
    fi
}
finish_install() {
    result=$?
    trap - EXIT
    if [ "$result" -ne 0 ] && [ "$mode" = "--headless-service" ] &&
       [ -n "$program_change" ] && [ -z "$trial_ready" ]; then
        if rollback_service; then
            printf '%s\n' 'Restored the programs and service configuration to their state before installation.' >&2
        else
            printf '%s\n' 'Could not complete service rollback. Remaining recovery files were kept.' >&2
            exit "$result"
        fi
    fi
    cleanup
    exit "$result"
}
trap finish_install EXIT
trap 'exit 1' HUP INT TERM

install -d -- "$stage/bin"
for program in $programs; do install -m 0755 -- "bin/$program" "$stage/bin/"; done
printf '%s\n' "$checksums" | (cd -- "$stage" && sha256sum --strict --check -)
for program in $programs; do
    case "$program" in
        # These programs require an inherited bootstrap from their authorized parent.
        wobbegong-encrypted-profile-client|wobbegong-authentication-ceremony-host|wobbegong-authentication-prompt|\
        wobbegong-native-authentication-worker|wobbegong-client-exec-evidence) continue ;;
        wobbegong-native-profile-launcher|wobbegong-device-recovery|wobbegong-native-attempt-service) startup_option=--help ;;
        *) startup_option=--version ;;
    esac
    if ! WBG_DATA_DIR="$stage" TOKIO_WORKER_THREADS=1 \
        timeout -k 1s 5s "$stage/bin/$program" "$startup_option" </dev/null >/dev/null; then
        printf '%s could not start on this machine. Choose a compatible Wobbegong build.\n' "$program" >&2
        exit 1
    fi
done
auto_service_vault=
if [ "$mode" = "--headless-service" ] && [ "$unit_action" = install ] &&
   [ -z "$service_vault" ] && [ ! -e "$vault_file" ]; then
    if ! selected_vault=$(cd -- "$install_origin" && "$stage/bin/wbg" vault list --selected) ||
       ! service_vault=$(printf '%s' "$selected_vault" | python3 -c '
import json
import os
import sys

try:
    vault, = json.load(sys.stdin)["vaults"]
    status = vault["vault_status"]
    if status == "missing":
        sys.exit(0)
    path = vault["data_dir"]
    if status == "found" and os.path.isabs(path) and not any(c in path for c in "\x00\r\n"):
        print(path)
        sys.exit(0)
except (KeyError, TypeError, ValueError):
    pass
sys.exit(1)
'); then
        printf '%s\n' 'Choose a complete existing vault with --data-dir, or restore its vault files before installing the service.' >&2
        exit 1
    fi
    if [ -n "$service_vault" ]; then auto_service_vault=yes; fi
fi
if [ -n "$service_vault" ]; then
    if ! command -v python3 >/dev/null 2>&1; then
        printf '%s\n' 'Selecting a service vault requires Python 3.' >&2
        exit 1
    fi
    if ! vault_status=$("$stage/bin/wbg" --data-dir "$service_vault" vault list) ||
       ! printf '%s' "$vault_status" | python3 -c '
import json
import sys

path = sys.argv[1]
vaults = json.load(sys.stdin)["vaults"]
valid = len(path.encode("utf-8")) <= 4095 and not any(c in path for c in "\r\n")
sys.exit(not (valid and len(vaults) == 1 and vaults[0]["vault_status"] == "found"))
' "$service_vault"; then
        printf '%s\n' 'Choose an existing service vault with a complete vault.db and vault.salt.' >&2
        exit 1
    fi
fi
if [ -e "$prefix" ] || [ -L "$prefix" ]; then
    manage_programs replace "$stage"
    program_change=replace
else
    mv -T -n -- "$stage" "$prefix"
    if [ -d "$stage" ]; then
        printf '%s\n' 'The private Wobbegong program directory appeared during install.' >&2
        exit 1
    fi
    program_change=install
fi
if [ "$mode" != "--headless-service" ]; then
    printf 'Wobbegong installed in %s/bin.\n' "$prefix"
fi
if [ "$mode" = "--desktop" ] || [ "$mode" = "--headless" ]; then
    cleanup
    trap - EXIT HUP INT TERM
    exec 9<&-
    if [ "$mode" = "--desktop" ]; then
        exec "$prefix/bin/wobbegong" --offline
    fi
    exec "$prefix/bin/wobbegong" --offline --no-open --ui-port 0 "$@"
fi
if [ "$mode" = "--headless-service" ]; then
    check_service_unit
    if [ "$unit_action" != keep ]; then
        install -d -- "$unit_dir"
        unit_stage=$(mktemp "$unit_dir/.wobbegong-service.XXXXXXXX")
        install -m 0644 -- "$unit" "$unit_stage"
        check_service_unit
        case "$unit_action" in
            install)
                mv -T -n -- "$unit_stage" "$unit_path"
                if [ ! -e "$unit_stage" ]; then unit_changed=yes; fi
                ;;
            upgrade)
                unit_backup=$(mktemp "$unit_dir/.wobbegong-service-backup.XXXXXXXX")
                cp -p -- "$unit_path" "$unit_backup"
                mv -T -f -- "$unit_stage" "$unit_path"
                unit_changed=yes
                ;;
        esac
    fi
    check_service_unit
    if [ "$unit_action" != keep ]; then
        printf '%s\n' 'The Wobbegong user service file changed during install.' >&2
        exit 1
    fi
    systemctl --user daemon-reload
    loaded_unit=$(systemctl --user show --property=FragmentPath --value "$unit")
    if [ -z "$loaded_unit" ] || [ ! "$loaded_unit" -ef "$unit_path" ]; then
        printf '%s\n' 'The systemd user session could not find the installed service. Check its configuration directory.' >&2
        exit 1
    fi
    if [ "$(systemctl --user show --property=Type --value "$unit")" != notify ]; then
        printf '%s\n' 'The systemd user session has a service override that disables readiness reporting. Manage that service separately.' >&2
        exit 1
    fi
    if [ -n "$service_vault" ]; then
        check_vault_selection_file
        vault_config=$(dirname -- "$vault_file")
        mkdir -p -- "$vault_config"
        vault_stage=$(mktemp "$vault_config/.headless-vault.XXXXXXXX")
        printf '%s\n' "$service_vault" > "$vault_stage"
        if [ -z "$auto_service_vault" ] && [ -f "$vault_file" ]; then
            vault_backup=$(mktemp "$vault_config/.headless-vault-backup.XXXXXXXX")
            cp -p -- "$vault_file" "$vault_backup"
        fi
        if [ -n "$auto_service_vault" ]; then
            mv -T -n -- "$vault_stage" "$vault_file"
            if [ -e "$vault_stage" ]; then
                printf '%s\n' 'The service vault selection changed during installation. Run the installer again.' >&2
                exit 1
            fi
        else
            mv -T -f -- "$vault_stage" "$vault_file"
        fi
        vault_changed=yes
    fi
    trial_started=yes
    if ! systemctl --user restart "$unit"; then
        printf '%s\n' 'Wobbegong could not start the new build. Check journalctl --user -u wobbegong-headless.service.' >&2
        exit 1
    fi
    # Manage only the bundled unit's WantedBy=default.target link.
    if [ ! -L "$startup_link" ] || [ ! "$startup_link" -ef "$unit_path" ]; then
        if ! mkdir -p -- "$(dirname -- "$startup_link")" || ! ln -sT -- "$unit_path" "$startup_link"; then
            printf '%s\n' 'Wobbegong automatic startup could not be enabled.' >&2
            exit 1
        fi
        startup_changed=yes
        if ! systemctl --user daemon-reload; then
            printf '%s\n' 'Could not reload systemd after enabling Wobbegong automatic startup.' >&2
            exit 1
        fi
    fi
    trial_ready=yes
    printf 'Wobbegong installed in %s/bin.\n' "$prefix"
    service_url=$(timeout -k 1s 5s systemctl --user show --property=StatusText --value "$unit" 2>/dev/null) ||
        service_url=
    service_port=${service_url#http://127.0.0.1:}
    service_port=${service_port%/}
    case "$service_port" in ''|0*|*[!0123456789]*) service_port=0 ;; esac
    vault_option=
    if [ -f "$vault_file" ]; then
        vault_option=' --service-vault'
    fi
    if [ "$service_url" = "http://127.0.0.1:$service_port/" ] &&
       [ "${#service_port}" -le 5 ] && [ "$service_port" -gt 0 ] && [ "$service_port" -le 65535 ]; then
        printf 'Open %s\n' "$service_url"
    else
        printf '%s\n' 'Read the running browser URL with this command.'
        printf '"$HOME/.local/wobbegong-secure-private/bin/wbg"%s ui url\n' "$vault_option"
    fi
    printf '%s\n' 'Run this to get a browser access code.'
    printf '"$HOME/.local/wobbegong-secure-private/bin/wbg"%s ui access-code\n' "$vault_option"
fi
