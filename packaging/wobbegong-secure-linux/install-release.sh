#!/bin/sh
set -eu

feed='https://raw.githubusercontent.com/bouldinnathan/Wobbegong/refs/heads/packages'
publisher='@PUBLISHER_FINGERPRINT@'
mode=desktop
automatic=ask

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

for option do
    case "$option" in
        --desktop|--headless|--router) mode=${option#--} ;;
        --auto-updates) automatic=yes ;;
        --manual-updates) automatic=no ;;
        *) die "Unknown option $option. Choose --desktop, --headless, or --router." ;;
    esac
done

[ "$(id -u)" -ne 0 ] || die 'Run the installer as your login user. It will request sudo for package setup.'
[ "$(uname -m)" = x86_64 ] || die 'This release supports x86-64 Linux.'
command -v sudo >/dev/null || die 'The installer requires sudo for package setup.'
. /etc/os-release
case "$ID:${VERSION_ID:-}" in
    ubuntu:24.04|debian:13) manager=apt ;;
    arch:*|manjaro:*) manager=pacman ;;
    *) die "Unsupported distribution: ${PRETTY_NAME:-$ID}. Use Ubuntu 24.04, Debian 13, Arch Linux, or Manjaro." ;;
esac

for name in wobbegong wbg wbgd; do
    path=$(command -v "$name" || true)
    case "$path" in
        ''|/usr/bin/*|/bin/*) ;;
        *) printf 'An earlier %s command may take precedence. Use /usr/bin/%s for this package.\n' "$name" "$name" ;;
    esac
done
if [ "$mode" = desktop ]; then
    [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] ||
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
    [ "$mode" != router ] || return 0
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
            if [ "$1" = before ]; then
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
check_vault before
if [ "$mode" = router ] && [ ! -e "$config/router.env" ]; then
    printf 'Router LAN or VPN IP (optional :port, recommended TCP 19410): '
    IFS= read -r listen
    case "$listen" in
        '') die 'A router listen address is required.' ;;
        *']') listen=$listen:19410 ;;
        *:*) ;;
        *) listen=$listen:19410 ;;
    esac
    printf 'Upstream host (optional :port). Press Enter to start the first relay on this network: '
    IFS= read -r relay
    case "$listen:$relay" in
        *[!a-zA-Z0-9_.:@%#\[\]-]*) die 'Enter a listen address and a pinned relay using address characters only.' ;;
    esac
    [ -n "$relay" ] || relay=none
fi

if [ "$manager" = pacman ]; then
    printf '%s\n' 'Installing uses pacman -Syu and upgrades the ENTIRE system, including unrelated apps.' \
        'This is separate from daily automatic updates. No firewall rules will be changed.'
    printf 'Continue with the system upgrade? [y/N] '
    IFS= read -r answer || die 'System upgrade cancelled.'
    case "$answer" in y|Y|yes|YES) ;; *) die 'System upgrade cancelled.' ;; esac
fi
if [ "$automatic" = ask ]; then
    current=off
    case "$manager" in
        apt)
            if [ -f /etc/apt/apt.conf.d/52wobbegong-updates ]; then current=on; fi
            printf 'Enable Wobbegong unattended upgrades and shared APT timers? [y/n, Enter keeps %s] ' "$current" ;;
        pacman)
            if systemctl is-enabled --quiet wobbegong-arch-updates.timer 2>/dev/null; then current=on; fi
            printf 'Enable daily automatic updates of the ENTIRE system? [y/n, Enter keeps %s] ' "$current" ;;
    esac
    read -r answer || answer=
    case "$answer" in
        y|Y|yes|YES) automatic=yes ;;
        n|N|no|NO) automatic=no ;;
        '') automatic=keep ;;
        *) die 'Expected y, n or Enter. No changes made.' ;;
    esac
fi
if [ "$automatic" = yes ] && [ "$manager" = pacman ]; then
    printf '%s\n' 'Automatic updates run pacman -Syu for the entire host.'
fi

sudo -v || die 'Administrator access is required. No package settings were changed.'
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
# Disable only this project's obsolete source before a prerequisite refresh.
# Keep a root-owned copy outside the package manager's active configuration.
apt_source=/etc/apt/sources.list.d/wobbegong.sources
pac_source=/etc/pacman.d/wobbegong.conf
keep_apt_source=no
keep_pac_source=no
if [ "$manager" = apt ] && [ -f "$apt_source" ]; then
    sudo install -D -m 0600 "$apt_source" /var/backups/wobbegong/previous.sources
    if grep -Fq '/wobbegong-releases/' "$apt_source"; then
        sudo mv "$apt_source" "$apt_source.disabled"
    else
        keep_apt_source=yes
    fi
fi
if [ "$manager" = apt ] && ! command -v gpg >/dev/null; then
    sudo apt-get update
    sudo apt-get install -y gpg
fi
curl --proto '=https' --tlsv1.2 -fsSL "$feed/wobbegong.gpg" -o "$work/publisher.gpg"
mkdir -m 0700 "$work/gnupg"
fingerprint=$(gpg --homedir "$work/gnupg" --batch --with-colons --show-keys "$work/publisher.gpg" |
    awk -F: '$1 == "pub" { primary = 1 } $1 == "fpr" && primary { print $10; primary = 0 }')
[ "$fingerprint" = "$publisher" ] || die 'The package publisher key did not match.'

if [ "$manager" = apt ]; then
    sudo install -D -m 0644 "$work/publisher.gpg" /etc/apt/keyrings/wobbegong.gpg
    printf 'Types: deb\nURIs: %s/apt\nSuites: stable\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/wobbegong.gpg\n' "$feed" |
        sudo tee /etc/apt/sources.list.d/wobbegong.sources >/dev/null
    if ! sudo apt-get -o APT::Update::Error-Mode=any update; then
        if [ "$keep_apt_source" = yes ]; then
            sudo install -m 0644 /var/backups/wobbegong/previous.sources "$apt_source"
        else
            sudo mv "$apt_source" "$apt_source.disabled"
        fi
        die 'Could not refresh APT. Check connectivity and rerun setup.'
    fi
    sudo apt-get install -y wobbegong
    if [ "$automatic" = yes ]; then
        sudo apt-get install -y unattended-upgrades
        sudo tee /etc/apt/apt.conf.d/52wobbegong-updates >/dev/null <<'EOF'
Unattended-Upgrade::Origins-Pattern { "o=Wobbegong,l=Wobbegong,a=stable"; };
EOF
        if ! apt-config dump | grep -Eq '^APT::Periodic::Update-Package-Lists "[1-9][0-9]*";'; then
            printf '%s\n' 'APT::Periodic::Update-Package-Lists "1";' |
                sudo tee -a /etc/apt/apt.conf.d/52wobbegong-updates >/dev/null
        fi
        if ! apt-config dump | grep -Eq '^APT::Periodic::Unattended-Upgrade "[1-9][0-9]*";'; then
            printf '%s\n' 'APT::Periodic::Unattended-Upgrade "1";' |
                sudo tee -a /etc/apt/apt.conf.d/52wobbegong-updates >/dev/null
        fi
        sudo systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
    elif [ "$automatic" = no ]; then
        sudo rm -f /etc/apt/apt.conf.d/52wobbegong-updates
    fi
else
    if [ -f "$pac_source" ]; then
        sudo install -D -m 0600 "$pac_source" /var/backups/wobbegong/previous.conf
        if ! grep -Fq '/wobbegong-releases/' "$pac_source"; then keep_pac_source=yes; fi
    fi
    sudo pacman-key --add "$work/publisher.gpg"
    sudo pacman-key --lsign-key "$publisher"
    printf '[wobbegong]\nSigLevel = Required DatabaseRequired TrustedOnly\nServer = %s/arch/$arch\n' "$feed" |
        sudo tee /etc/pacman.d/wobbegong.conf >/dev/null
    if ! grep -Fxq 'Include = /etc/pacman.d/wobbegong.conf' /etc/pacman.conf; then
        printf '\nInclude = /etc/pacman.d/wobbegong.conf\n' | sudo tee -a /etc/pacman.conf >/dev/null
    fi
    if ! sudo pacman -Syu --needed wobbegong/wobbegong; then
        # Keep the Include target present so the normal pacman config parses.
        if [ "$keep_pac_source" = yes ]; then
            sudo install -m 0644 /var/backups/wobbegong/previous.conf "$pac_source"
        else
            printf '%s\n' '# Wobbegong setup interrupted. Rerun its installer to enable.' |
                sudo tee "$pac_source" >/dev/null
        fi
        die 'Upgrade interrupted. Finish a full system upgrade before installing packages.'
    fi
    if [ "$automatic" = yes ]; then
        sudo tee /etc/systemd/system/wobbegong-arch-updates.service >/dev/null <<'EOF'
[Unit]
Description=Apply scheduled pacman system updates
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/bin/pacman -Syu --noconfirm
EOF
        sudo tee /etc/systemd/system/wobbegong-arch-updates.timer >/dev/null <<'EOF'
[Unit]
Description=Apply pacman system updates at 04:00 local time

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=30m

[Install]
WantedBy=timers.target
EOF
        sudo systemctl daemon-reload
        sudo systemctl enable --now wobbegong-arch-updates.timer
    elif [ "$automatic" = no ] && [ -f /etc/systemd/system/wobbegong-arch-updates.timer ]; then
        sudo systemctl disable --now wobbegong-arch-updates.timer
    fi
fi

check_vault after
case "$mode" in
    desktop)
        printf '%s\n' 'If no window opens, keep this terminal open. In another terminal run:' \
            '/usr/bin/wbg ui url' 'Open that URL in a local browser, then run:' '/usr/bin/wbg ui access-code'
        /usr/bin/wobbegong --allow-pinned-remote-relays --no-relay-discovery
        ;;
    headless)
        sudo loginctl enable-linger "$(id -un)"
        systemctl --user daemon-reload
        systemctl --user enable --now wobbegong-headless.service
        /usr/bin/wbg $vault_flag ui url ||
            die 'Check systemctl --user status wobbegong-headless.service and the selected vault, then retry.'
        printf 'As this user, run /usr/bin/wbg %sui access-code for a one-use browser code.\n' "${vault_flag:+$vault_flag }"
        ;;
    router)
        if [ ! -e "$config/router.env" ]; then
            case "$relay" in
                none|*'#'*) ;;
                *) relay=$(/usr/bin/wbg relay trust "$relay") || die 'Upstream not approved. Router configuration unchanged.' ;;
            esac
            /usr/bin/wbgd --managed-router --relay --allow-pinned-remote-relays \
                --check-router-config --data-dir "$state" --listen-addr "$listen" --bootstrap-relay "$relay"
            umask 077
            mkdir -p "$config"
            printf 'WBG_ROUTER_LISTEN=%s\nWBG_ROUTER_BOOTSTRAP=%s\n' "$listen" "$relay" >"$work/router.env"
            (set -C; cat "$work/router.env" >"$config/router.env") || die 'Router configuration exists. Retry to keep it.'
        else
            printf '%s\n' 'Keeping the existing router settings, upstream and identity.'
        fi
        sudo loginctl enable-linger "$(id -un)"
        systemctl --user daemon-reload
        systemctl --user enable --now wobbegong-router.service
        /usr/bin/wbg --data-dir "$state" relay fingerprint
        printf '%s\n' 'Router listening. Allow its TCP port only from trusted LAN or VPN peers.' \
            'Listening alone does not mean traffic has been forwarded. To see connections and forwarding counts, run:' \
            '/usr/bin/wbg --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" status'
        ;;
esac
