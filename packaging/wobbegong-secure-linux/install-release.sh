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

if [ "$mode" = router ]; then
    printf 'Router listen address (IP:port): '
    IFS= read -r listen
    printf 'Approved bootstrap relay (host:port#key): '
    IFS= read -r relay
    case "$listen:$relay" in
        *[!a-zA-Z0-9_.:@%#\[\]-]*) die 'Enter a listen address and a pinned relay using address characters only.' ;;
    esac
    [ -n "$listen" ] && [ -n "$relay" ] || die 'Both router addresses are required.'
fi

if [ "$automatic" = ask ]; then
    case "$manager" in
        apt) printf 'Enable automatic Wobbegong package updates? [y/N] ' ;;
        pacman) printf 'Enable daily automatic updates of the ENTIRE system? [y/N] ' ;;
    esac
    read -r answer || answer=
    case "$answer" in y|Y|yes|YES) automatic=yes ;; *) automatic=no ;; esac
fi
if [ "$automatic" = yes ] && [ "$manager" = pacman ]; then
    printf '%s\n' 'Automatic updates run pacman -Syu for the entire host.'
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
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
    sudo apt-get update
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
    fi
else
    sudo pacman-key --add "$work/publisher.gpg"
    sudo pacman-key --lsign-key "$publisher"
    printf '[wobbegong]\nSigLevel = Required DatabaseRequired TrustedOnly\nServer = %s/arch/$arch\n' "$feed" |
        sudo tee /etc/pacman.d/wobbegong.conf >/dev/null
    if ! grep -Fxq 'Include = /etc/pacman.d/wobbegong.conf' /etc/pacman.conf; then
        printf '\nInclude = /etc/pacman.d/wobbegong.conf\n' | sudo tee -a /etc/pacman.conf >/dev/null
    fi
    sudo pacman -Syu --needed wobbegong/wobbegong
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
    fi
fi

case "$mode" in
    desktop) /usr/bin/wobbegong --offline ;;
    headless)
        sudo loginctl enable-linger "$(id -un)"
        systemctl --user daemon-reload
        systemctl --user enable --now wobbegong-headless.service
        printf '%s\n' 'Open http://127.0.0.1:28421/ and run wbg --service-vault ui access-code for the pairing code.'
        ;;
    router)
        config=${XDG_CONFIG_HOME:-$HOME/.config}/wobbegong
        state=${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router
        /usr/bin/wbgd --managed-router --relay --allow-pinned-remote-relays \
            --check-router-config --data-dir "$state" --listen-addr "$listen" --bootstrap-relay "$relay"
        umask 077
        mkdir -p "$config"
        printf 'WBG_ROUTER_LISTEN=%s\nWBG_ROUTER_BOOTSTRAP=%s\n' "$listen" "$relay" >"$work/router.env"
        if [ -e "$config/router.env" ] && ! cmp -s "$config/router.env" "$work/router.env"; then
            die "A different router configuration exists in $config/router.env."
        fi
        install -m 0600 "$work/router.env" "$config/router.env"
        sudo loginctl enable-linger "$(id -un)"
        systemctl --user daemon-reload
        systemctl --user enable --now wobbegong-router.service
        printf '%s\n' 'Wobbegong Router is running. Use systemctl --user status wobbegong-router.service for its status.'
        ;;
esac
