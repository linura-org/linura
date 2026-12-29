#!/usr/bin/bash
set -euo pipefail

# Called by the two disposable launchers. The second UART is private to
# this QEMU child. Never discover the host key over the forwarded TCP port.
pin_guest_ssh() {
    local key=$1 port=$2 serial=$3 pid=$4 deadline=$5
    local pin="$key.known_hosts" config="$key.config" line
    [[ "$key" =~ ^/[a-zA-Z0-9_./+-]+$ && "$port" =~ ^[1-9][0-9]{0,4}$ ]] || return 1
    ((port <= 65535)) || return 1
    [[ ! -e "$pin" && ! -L "$pin" && ! -e "$config" && ! -L "$config" ]] || return 1
    while kill -0 "$pid" 2>/dev/null && ((SECONDS < deadline)); do
        if [[ -f "$serial" && ! -L "$serial" ]] &&
            IFS= read -r -n 128 line <"$serial"; then
            [[ $(stat -c %s -- "$serial") -eq $(("${#line}" + 1)) ]] || return 1
            line=${line%$'\r'}
            [[ "$line" =~ ^ssh-ed25519\ [a-zA-Z0-9+/]{68}$ ]] || return 1
            (
                set -C
                umask 077
                printf '%s\n' "$line" | ssh-keygen -l -f - >/dev/null || exit 1
                printf 'linura-disposable-%s %s\n' "$port" "$line" >"$pin" || exit 1
                cat >"$config" <<EOF
Host *
    HostKeyAlias linura-disposable-$port
    HostKeyAlgorithms ssh-ed25519
    UserKnownHostsFile "$pin"
    GlobalKnownHostsFile none
    StrictHostKeyChecking yes
    UpdateHostKeys no
    VerifyHostKeyDNS no
    IdentitiesOnly yes
    IdentityAgent none
    ForwardAgent no
    BatchMode yes
    ConnectTimeout 3
EOF
            ) || return 1
            return 0
        fi
        sleep 1
    done
    return 1
}

guest_ssh_ready() {
    local key=$1 port=$2 diagnostic
    if diagnostic=$(LC_ALL=C ssh -F "$key.config" -i "$key" -p "$port" linura@127.0.0.1 true 2>&1 >/dev/null); then
        return 0
    fi
    # Do not print untrusted server banners. Only transient boot failures
    # may be retried under the existing readiness deadline.
    case "$diagnostic" in
        *"Host key verification failed"* | *"REMOTE HOST IDENTIFICATION HAS CHANGED"* | *"no matching host key type"*) return 2 ;;
    esac
    return 1
}

key=$1
port=$2
serial=$3
pid=$4
[[ "$pid" =~ ^[1-9][0-9]*$ ]] || exit 1
deadline=$((SECONDS + 420))
pin_guest_ssh "$key" "$port" "$serial" "$pid" "$deadline" || {
    echo "Disposable guest did not publish a valid SSH identity" >&2
    exit 1
}
while kill -0 "$pid" 2>/dev/null && ((SECONDS < deadline)); do
    if guest_ssh_ready "$key" "$port"; then
        exit 0
    elif [[ $? -eq 2 ]]; then
        echo "Disposable guest SSH host key verification failed" >&2
        exit 1
    fi
    sleep 1
done
echo "Guest exited or authenticated SSH readiness deadline expired" >&2
exit 1
