#!/bin/sh
set -eu

if [ "$#" -ne 2 ] || [ "$(id -u)" -eq 0 ]; then
    printf '%s\n' 'Run as your non-root Linux user with a numeric listen address and an approved relay pin.' >&2
    exit 2
fi

listen=$1
bootstrap=$2
# Keep these values literal in the systemd environment file. wbgd validates
# the complete endpoint and pin before the file is installed.
case "$listen$bootstrap" in
    *[!a-zA-Z0-9.:%\[\]#_-]*)
        printf '%s\n' 'The router addresses contain unsupported characters.' >&2
        exit 2 ;;
esac

cd -- "$(dirname -- "$0")"
config_dir="${XDG_CONFIG_HOME:-$HOME/.config}"
router_config="$config_dir/wobbegong/router.env"
unit=wobbegong-router.service
unit_path="$config_dir/systemd/user/$unit"
program_dir="$HOME/.local/wobbegong-router"
state_dir="${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router"
uid=$(id -u)

umask 077
mkdir -p -- "$config_dir/wobbegong" "$config_dir/systemd/user"
exec 8>"$config_dir/wobbegong/router-install.lock"
flock -n 8
loaded_unit=$(systemctl --user show --property=FragmentPath --value "$unit")
if [ -n "$loaded_unit" ] && [ "$loaded_unit" != "$unit_path" ]; then
    printf '%s\n' 'A router service from another location already exists.' >&2
    exit 1
fi
stage=$(mktemp -d "$config_dir/wobbegong/.router-install.XXXXXXXX")
new_config=
new_unit=
migrate_unit=
installed=
matches_unit() {
    [ ! -L "$unit_path" ] && [ -f "$unit_path" ] && cmp -s -- "$1" "$unit_path"
}
finish() {
    result=$?
    trap - EXIT
    if [ -z "$installed" ]; then
        if [ -n "$new_unit" ]; then
            systemctl --user disable --now "$unit" >&2 || :
            rm -f -- "$unit_path"
            systemctl --user daemon-reload >&2 || :
        elif [ -f "$stage/backup" ] && [ ! -e "$stage/unit" ]; then
            # The atomic replacement completed. Never overwrite a later edit.
            if ! matches_unit "$unit" || ! mv -Tf -- "$stage/backup" "$unit_path"; then
                printf 'Could not restore the previous service. Review the backup at %s/backup.\n' "$stage" >&2
                exit "$result"
            fi
            systemctl --user daemon-reload >&2 || :
        fi
        if [ -n "$new_config" ]; then rm -f -- "$router_config"; fi
    fi
    rm -f -- "$stage/router.env" "$stage/unit" "$stage/previous" "$stage/backup"
    rmdir -- "$stage"
    exit "$result"
}
trap finish EXIT
trap 'exit 1' HUP INT TERM

if { [ -L "$unit_path" ] || [ -e "$unit_path" ]; } && ! matches_unit "$unit"; then
    # Only the previous bundled service may migrate without operator review.
    sed '/^ExecStart=/s/ --data-dir / --media-quota-mib 64 --relay-retention-hours 24 --data-dir /' \
        "$unit" >"$stage/previous"
    if ! matches_unit "$stage/previous"; then
        printf '%s\n' 'The installed router unit differs from the bundled one. Review the local unit before updating.' >&2
        exit 1
    fi
    migrate_unit=yes
fi

printf 'WBG_ROUTER_LISTEN=%s\nWBG_ROUTER_BOOTSTRAP=%s\n' "$listen" "$bootstrap" >"$stage/router.env"
if [ -L "$router_config" ] || { [ -e "$router_config" ] && ! cmp -s -- "$stage/router.env" "$router_config"; }; then
    printf '%s\n' 'This user already has a different router configuration. Review it before changing the listen address or relay pin.' >&2
    exit 1
fi

printf '%s\n' 'This router starts at boot without an account. It forwards encrypted traffic and holds temporary mail, directory records and media.' \
    'Media defaults to 64 MiB and 24 hours per copy. Saved limits take priority.' \
    'Without saved limits, local link speed and power set separate rates for forwarding and serving stored data at startup.' \
    'Each rate is 128–1024 KiB/s (128 on battery, 256 when unknown).' \
    'New copies must leave 256 MiB free plus room for database writes.' \
    'Low or unknown free space pauses new copies without deleting existing ones.'
WBG_INSTALL_PREFIX="$program_dir" /bin/sh ./install.sh
"$program_dir/bin/wbgd" --managed-router --relay --allow-pinned-remote-relays \
    --check-router-config --data-dir "$state_dir" --listen-addr "$listen" \
    --bootstrap-relay "$bootstrap"

if [ ! -e "$router_config" ]; then
    ln -T -- "$stage/router.env" "$router_config"
    new_config=yes
fi
if [ -n "$migrate_unit" ]; then
    install -m 0644 -- "$unit" "$stage/unit"
    # The hard link preserves the original and requires the same filesystem
    # for the replacement and rollback renames. Recheck after preflight.
    ln -T -- "$unit_path" "$stage/backup"
    if ! matches_unit "$stage/previous" || [ ! "$stage/backup" -ef "$unit_path" ]; then
        printf '%s\n' 'The router service changed during setup. Review the local unit before updating.' >&2
        exit 1
    fi
    mv -Tf -- "$stage/unit" "$unit_path"
elif [ ! -e "$unit_path" ]; then
    install -m 0644 -- "$unit" "$stage/unit"
    ln -T -- "$stage/unit" "$unit_path"
    new_unit=yes
fi
systemctl --user daemon-reload
systemctl --user restart "$unit"
systemctl --user enable "$unit"
if [ "$(loginctl show-user "$uid" --property=Linger --value)" != yes ]; then
    loginctl enable-linger "$uid"
fi
installed=yes
printf '%s\n' 'Wobbegong Router is running and will start on boot. Inspect it with systemctl --user status wobbegong-router.service.'
printf '%s\n' 'Review limits with "$HOME/.local/wobbegong-router/bin/wbg" router limits.' \
    'Run "$HOME/.local/wobbegong-router/bin/wbg" router settings to manage this router.' \
    'Choose limits to adjust usage, pause to stop new media copies, or off to stop the router and disable startup.'
