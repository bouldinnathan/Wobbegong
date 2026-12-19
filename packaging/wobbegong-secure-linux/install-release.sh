#!/bin/sh
set -eu

feed='https://raw.githubusercontent.com/bouldinnathan/Wobbegong/refs/heads/packages'
publisher='6FBAD2C7D57EFB7F47EDCC0866CED987EB41D252'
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
    while :; do
        choices=$(WBG_ROUTER_INTERFACE= sh "$work/router-address" list) || die 'Could not read this computer’s network addresses.'
        default_ip=$(printf '%s\n' "$choices" | awk '$3=="default" {print $1;exit}')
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

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
check_vault before
if [ "$mode" = router ] && [ ! -e "$config/router.env" ]; then
    choose_listener
    ask_upstream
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
        # Match the installed package, including older packages that predate
        # the distinction between a nearby suggestion and an approved pin.
        if grep -Fxq 'Exec=/usr/bin/wobbegong --allow-pinned-remote-relays' \
            /usr/share/applications/org.wobbegong.Wobbegong.desktop 2>/dev/null; then
            /usr/bin/wobbegong --allow-pinned-remote-relays
        else
            /usr/bin/wobbegong --allow-pinned-remote-relays --no-relay-discovery
        fi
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
            verify_upstream
            if [ -n "$listen" ]; then
                /usr/bin/wbgd --managed-router --relay --allow-pinned-remote-relays \
                    --check-router-config --data-dir "$state" --listen-addr "$listen" --bootstrap-relay "$relay"
            fi
            save_router_settings
        else
            printf '%s\n' 'Keeping the existing router settings, upstream and identity.'
        fi
        sudo loginctl enable-linger "$(id -un)"
        systemctl --user daemon-reload
        if [ "${automatic_address:-no}" = yes ] && [ -z "${listen:-}" ]; then
            systemctl --user enable --now --no-block wobbegong-router.service
            printf '%s\n' 'Waiting for a private network. The router will retry automatically.' \
                'Check progress with systemctl --user status wobbegong-router.service'
            exit 0
        fi
        systemctl --user enable --now wobbegong-router.service ||
            die 'Could not start the router. Check the address and port with systemctl --user status wobbegong-router.service'
        printf '%s\n' 'Router listening. Share this address and fingerprint with people you trust:'
        /usr/bin/wbg --data-dir "$state" relay fingerprint
        if grep -qx 'WBG_ROUTER_BOOTSTRAP=none' "$config/router.env"; then
            printf '%s\n' 'Running independently. Other devices can connect directly using the address above.' \
                'This router does not search for other networks. To connect another router later, see:' \
                'https://github.com/bouldinnathan/Wobbegong/blob/main/packaging/wobbegong-secure-linux/PUBLIC_INSTALL.md#set-up-a-router'
        else
            upstream=$(/usr/bin/wbg --data-dir "$state" status | awk -F'"' '/^[[:space:]]*"relay_addr": "/ {print $4;exit}')
            if [ -n "$upstream" ]; then
                printf 'Connected to another Wobbegong router at %s.\n' "$upstream"
            else
                printf '%s\n' 'Still connecting to the other Wobbegong router. The service will retry automatically.'
            fi
        fi
        printf '%s\n' 'Allow its TCP port only from trusted LAN or VPN peers.' \
            'Listening alone does not mean traffic has been forwarded. To see connections and forwarding counts, run:' \
            '/usr/bin/wbg --data-dir "${XDG_STATE_HOME:-$HOME/.local/state}/wobbegong-router" status'
        ;;
esac
