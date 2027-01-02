#!/bin/sh
# Public Linux packages only. Never remove vaults, configuration or router state.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

case "${1:-}" in
    --help|-h)
        printf '%s\n' 'wobbegong-uninstall [--check]' \
            'Remove the public Linux package, its services, update settings and feed.' \
            'Keep accounts, router identities and configuration. Use --check to preview.'
        exit 0 ;;
    ''|--check) ;;
    *) die 'Use wobbegong-uninstall [--check]. There is no data deletion option.' ;;
esac
[ "$#" -le 1 ] || die 'Use wobbegong-uninstall [--check].'
[ "$(id -u)" -ne 0 ] || die 'Sign in as the service user and run without sudo.'
. /etc/os-release
case "$ID" in
    ubuntu|debian)
        manager=apt
        [ "$(dpkg-query -W -f='${db:Status-Status}' wobbegong 2>/dev/null)" = installed ] ||
            die 'The public wobbegong package is not installed.' ;;
    arch|manjaro)
        manager=pacman
        pacman -Qq wobbegong >/dev/null 2>&1 ||
            die 'The public wobbegong package is not installed.' ;;
    *) die 'This tool supports Ubuntu, Debian, Arch Linux and Manjaro.' ;;
esac

# Refuse to overwrite a mixed file, a link or a locally replaced unit.
review() {
    die "Review $1 before retrying. It differs from the installer’s file."
}
present() {
    [ ! -L "$1" ] || review "$1"
    [ -e "$1" ] || return 1
    [ -f "$1" ] && [ -r "$1" ] || review "$1"
}

base=https://raw.githubusercontent.com/bouldinnathan
check_feed() {
    for repo in Wobbegong wobbegong-releases; do
        url=$base/$repo/refs/heads/packages
        if [ "$manager" = apt ]; then
            printf 'Types: deb\nURIs: %s/apt\nSuites: stable\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/wobbegong.gpg\n' "$url"
        else
            printf '[wobbegong]\nSigLevel = Required DatabaseRequired TrustedOnly\nServer = %s/arch/$arch\n' "$url"
        fi | cmp -s - "$source_file" && return 0
    done
    review "$source_file"
}

only_service=/etc/systemd/system/wobbegong-only-updates.service
only_timer=/etc/systemd/system/wobbegong-only-updates.timer
mode_file=/etc/wobbegong/update-mode
if [ -e /etc/wobbegong ] || [ -L /etc/wobbegong ]; then
    [ -d /etc/wobbegong ] && [ ! -L /etc/wobbegong ] &&
        [ "$(stat -c '%u:%a' /etc/wobbegong)" = 0:755 ] || review /etc/wobbegong
fi
if present "$mode_file"; then
    [ "$(stat -c '%u:%a:%h' "$mode_file")" = 0:644:1 ] || review "$mode_file"
    printf '%s\n' automatic | cmp -s - "$mode_file" ||
        printf '%s\n' ask | cmp -s - "$mode_file" ||
        printf '%s\n' manual | cmp -s - "$mode_file" || review "$mode_file"
fi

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

if present "$only_service"; then
    write_only_service | cmp -s - "$only_service" || review "$only_service"
fi
if present "$only_timer"; then
    write_only_timer | cmp -s - "$only_timer" ||
        write_only_timer | grep -Fvx 'AccuracySec=1s' | cmp -s - "$only_timer" ||
        write_only_timer daily | cmp -s - "$only_timer" ||
        write_only_timer daily | grep -Fvx 'Persistent=true' | cmp -s - "$only_timer" ||
        review "$only_timer"
fi
if [ -f "$only_service" ] && systemctl is-active --quiet wobbegong-only-updates.service; then
    die 'A Wobbegong update is running. Wait for it to finish and try again.'
fi

units=
for unit in wobbegong-headless.service wobbegong-router.service; do
    fragment=$(systemctl --user show -p FragmentPath --value "$unit") ||
        die 'Sign in directly as the service user with a working systemd user session.'
    case "$fragment" in
        /usr/lib/systemd/user/"$unit"|/lib/systemd/user/"$unit") units="$units $unit" ;;
        *) die "Review the local override for $unit before removing the package." ;;
    esac
done

if [ "$manager" = apt ]; then
    source_file=/etc/apt/sources.list.d/wobbegong.sources
    updates=/etc/apt/apt.conf.d/52wobbegong-updates
    if present "$updates"; then
        # The installer adds the two periodic settings only if absent elsewhere.
        awk 'NR==1 && $0=="Unattended-Upgrade::Origins-Pattern { \"o=Wobbegong,l=Wobbegong,a=stable\"; };" {next}
            NR>1 && $0=="APT::Periodic::Update-Package-Lists \"1\";" {next}
            NR>1 && $0=="APT::Periodic::Unattended-Upgrade \"1\";" {next}
            {exit 1} END {if (!NR) exit 1}' "$updates" || review "$updates"
    fi
else
    source_file=/etc/pacman.d/wobbegong.conf
    config=/etc/pacman.conf
    timer=/etc/systemd/system/wobbegong-arch-updates.timer
    service=/etc/systemd/system/wobbegong-arch-updates.service
    present "$config" || review "$config"
    if grep -F 'wobbegong.conf' "$config" | grep -Fvxq 'Include = /etc/pacman.d/wobbegong.conf'; then
        review "$config"
    fi
    if present "$timer"; then
        cmp -s - "$timer" <<'EOF' || review "$timer"
[Unit]
Description=Apply pacman system updates at 04:00 local time

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=30m

[Install]
WantedBy=timers.target
EOF
    fi
    if present "$service"; then
        cmp -s - "$service" <<'EOF' || review "$service"
[Unit]
Description=Apply scheduled pacman system updates
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/pacman -Syu --noconfirm
EOF
    fi
    if systemctl is-active --quiet wobbegong-arch-updates.service || [ -e /var/lib/pacman/db.lck ]; then
        die 'A package transaction may be running. Wait for it to finish and try again.'
    fi
fi
if present "$source_file"; then check_feed; fi

printf '%s\n' 'Close Wobbegong on all accounts before continuing.' \
    "Stop this user’s services:$units" \
    'Remove the system-wide wobbegong package, its update settings and feed.' \
    'Keep vaults, router keys, configuration, shared timers and keyrings.'
[ "${1:-}" != --check ] || exit 0
printf 'Type remove to continue: '
IFS= read -r answer && [ "$answer" = remove ] || die 'Cancelled. No changes made.'
# Use the same authorization check as the installer on sudo-rs.
sudo /usr/bin/true
for unit in $units; do
    systemctl --user disable --now "$unit"
done

# Keep the package feed intact if the package manager refuses the transaction.
if [ "$manager" = apt ]; then
    sudo dpkg --remove wobbegong
    if present "$updates"; then sudo rm -- "$updates"; fi
else
    sudo pacman -R --noconfirm wobbegong
    if present "$timer"; then
        sudo systemctl disable --now wobbegong-arch-updates.timer
        sudo rm -- "$timer"
    fi
    if present "$service"; then sudo rm -- "$service"; fi
    # Remove only our literal Include before removing its target.
    if grep -Fxq 'Include = /etc/pacman.d/wobbegong.conf' "$config"; then
        sudo sed -i '\|^Include = /etc/pacman\.d/wobbegong\.conf$|d' "$config"
    fi
fi
if present "$only_timer"; then
    sudo systemctl disable --now wobbegong-only-updates.timer
    sudo rm -- "$only_timer"
fi
if present "$only_service"; then sudo rm -- "$only_service"; fi
if present "$mode_file"; then sudo rm -- "$mode_file"; fi
sudo systemctl daemon-reload
if present "$source_file"; then sudo rm -- "$source_file"; fi
systemctl --user daemon-reload
printf '%s\n' 'Wobbegong removed. Your local data is available for reinstallation.'
