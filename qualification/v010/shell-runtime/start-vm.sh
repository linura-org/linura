#!/usr/bin/bash
set -euo pipefail

image=""
seed=""
ssh_port=2223
memory=6144
cpus=4
nic_mac=""
persistent=0
mode="automated"
display_backend="none"
acceleration="tcg" # Keep historical builder, interactive and ad-hoc caller defaults.
vnc_display=0
run_id="${LINURA_RUN_ID:-}"
source_root="${LINURA_SOURCE_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
qmp_socket=""
storage_inventory=0
managed_storage=0
display_bus_socket=""
host_key_serial=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host-key-serial)
            host_key_serial=1
            shift
            ;;
        --run-id)
            run_id="$2"
            shift 2
            ;;
        --source-root)
            source_root="$2"
            shift 2
            ;;
        --image)
            image="$2"
            shift 2
            ;;
        --seed)
            seed="$2"
            shift 2
            ;;
        --ssh-port)
            ssh_port="$2"
            shift 2
            ;;
        --memory)
            memory="$2"
            shift 2
            ;;
        --cpus)
            cpus="$2"
            shift 2
            ;;
        --nic-mac)
            nic_mac="$2"
            shift 2
            ;;
        --persistent)
            persistent=1
            shift
            ;;
        --mode)
            mode="$2"
            shift 2
            ;;
        --display)
            display_backend="$2"
            shift 2
            ;;
        --acceleration)
            acceleration="$2"
            shift 2
            ;;
        --vnc-display)
            vnc_display="$2"
            shift 2
            ;;
        --storage-inventory)
            storage_inventory=1
            shift
            ;;
        --managed-storage)
            managed_storage=1
            shift
            ;;
        --qmp-socket)
            qmp_socket="$2"
            shift 2
            ;;
        --display-bus-socket)
            display_bus_socket="$2"
            shift 2
            ;;
        *)
            echo "unsupported argument: $1" >&2
            exit 2
            ;;
    esac
done

[[ -f "$image" ]] || {
    echo "image not found: $image" >&2
    exit 2
}
[[ -f "$seed" ]] || {
    echo "seed not found: $seed" >&2
    exit 2
}
[[ "$ssh_port" =~ ^[0-9]+$ ]] && ((ssh_port >= 1 && ssh_port <= 65535)) || {
    echo "invalid ssh port" >&2
    exit 2
}
[[ "$memory" =~ ^[0-9]+$ ]] && ((memory >= 1024 && memory <= 65536)) || {
    echo "invalid memory" >&2
    exit 2
}
[[ "$cpus" =~ ^[0-9]+$ ]] && ((cpus >= 1 && cpus <= 64)) || {
    echo "invalid cpu count" >&2
    exit 2
}
[[ "$nic_mac" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || {
    echo "invalid NIC MAC" >&2
    exit 2
}
[[ "$mode" == "automated" || "$mode" == "interactive" || "$mode" == "s21-display" ]] || {
    echo "mode must be automated, interactive or s21-display" >&2
    exit 2
}
[[ "$acceleration" == tcg || "$acceleration" == kvm ]] || {
    echo "unsupported VM acceleration" >&2
    exit 2
}
if [[ "$acceleration" == kvm ]]; then
    [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] || {
        echo "requested KVM acceleration is unavailable or inaccessible" >&2
        exit 2
    }
fi
[[ "$vnc_display" =~ ^[0-9]+$ ]] && ((vnc_display <= 99)) || {
    echo "invalid VNC display" >&2
    exit 2
}

display_args=()
qemu=qemu-system-x86_64
gpu_args=(-device virtio-gpu-pci,id=linura-qualification-gpu,bus=linura-qualification-gpu-port,addr=0x0,x-pcie-pm-no-soft-reset=on)
if [[ "$mode" != s21-display && -n "$display_bus_socket" ]]; then
    echo "display bus is restricted to the S21 disposable qualification profile" >&2
    exit 2
fi
case "$mode:$display_backend" in
    automated:none)
        display_args=(-display none)
        ;;
    s21-display:dbus)
        # A private headless device-control transport, never the desktop/session
        # bus, TCP or an interactive display. SetUIInfo changes actual emulated
        # connector state; its reply is NOT independent guest DRM evidence.
        [[ "$acceleration" == kvm && -n "$qmp_socket" && "$persistent" -eq 0 &&
            "$memory" == 6144 && "$cpus" == 4 ]] || {
            echo "S21 display requires disposable KVM, QMP and the qualified resource profile" >&2
            exit 2
        }
        qemu=/usr/bin/qemu-system-x86_64
        display_backends="$(timeout --kill-after=1s 2s "$qemu" -display help)" &&
            [[ $'\n'"${display_backends}"$'\n' == *$'\ndbus\n'* ]] || {
            echo "S21 display requires the installed QEMU D-Bus backend" >&2
            exit 2
        }
        python3 -I -S "$source_root/qualification/v010/session-security/display_console.py" \
            check-socket "$display_bus_socket" || exit 2
        display_args=(-display "dbus,addr=unix:path=$display_bus_socket,gl=off")
        gpu_args=(-device virtio-gpu-pci,id=linura-qualification-gpu,bus=linura-qualification-gpu-port,addr=0x0,x-pcie-pm-no-soft-reset=on,max_outputs=2)
        ;;
    interactive:gtk)
        [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]] || {
            echo "interactive GTK display requires DISPLAY or WAYLAND_DISPLAY" >&2
            exit 2
        }
        display_args=(-display gtk,gl=off,show-cursor=on)
        ;;
    interactive:vnc)
        display_args=(-display none -vnc "127.0.0.1:$vnc_display")
        ;;
    automated:*)
        echo "automated mode requires --display none" >&2
        exit 2
        ;;
    interactive:*)
        echo "interactive mode requires --display gtk or --display vnc" >&2
        exit 2
        ;;
    s21-display:*)
        echo "S21 display mode requires its private --display dbus transport" >&2
        exit 2
        ;;
esac

snapshot_args=(-snapshot)
qmp_args=()
if [[ "$managed_storage" -eq 1 ]]; then
    [[ "$mode" == automated && "$storage_inventory" -eq 0 &&
        "$persistent" -eq 0 && -n "$qmp_socket" ]] || {
        echo "managed storage requires a separate snapshot and private QMP" >&2
        exit 2
    }
fi
if [[ -n "$qmp_socket" ]]; then
    # Optional qualification input transport, never TCP or an existing socket.
    # Restrict QEMU's control channel to the invoking runner's private directory.
    [[ "$qmp_socket" =~ ^/[a-zA-Z0-9_./-]+$ && ${#qmp_socket} -le 100 ]] || {
        echo "invalid private QMP socket path" >&2
        exit 2
    }
    qmp_parent="$(dirname -- "$qmp_socket")"
    [[ "$(realpath -e -- "$qmp_parent")" == "$qmp_parent" &&
    "$(stat -c '%u:%a' -- "$qmp_parent")" == "$EUID:700" &&
    ! -e "$qmp_socket" && ! -L "$qmp_socket" ]] || {
        echo "QMP requires an unused socket in an owned private directory" >&2
        exit 2
    }
    umask 077
    qmp_args=(-qmp "unix:$qmp_socket,server=on,wait=off")
    if [[ "$managed_storage" -eq 1 ]]; then
        # Both root hubs must be empty until provisioning and enforcement
        # complete. The input path must survive global USB quarantine.
        qmp_args+=(-device virtio-tablet-pci -device qemu-xhci,id=linura-s21-storage-usb)
    else
        qmp_args+=(-device qemu-xhci,id=linura-s17-input-usb
            -device usb-tablet,bus=linura-s17-input-usb.0)
    fi
fi
if [[ "$storage_inventory" -eq 1 ]]; then
    [[ "$mode" == automated && -n "$qmp_socket" ]] || {
        echo "the disposable storage probe requires the automated guest and private QMP" >&2
        exit 2
    }
    # Fixed zero-filled media with no host path. This exercises discovery,
    # never persistence, filesystem writes or a physical power transition.
    # Give storage its own virtual controller, separate from session input.
    qmp_args+=(-device qemu-xhci,id=linura-s21-storage-usb
        -blockdev driver=null-co,node-name=linura-s21-blank,size=67108864,read-zeroes=on
        -device usb-storage,bus=linura-s21-storage-usb.0,drive=linura-s21-blank,serial=LINURA-S21-4,removable=on)
fi
if [[ "$persistent" -eq 1 ]]; then
    snapshot_args=()
fi

storage_environment="arch-hyprland-runtime"
[[ "$mode" != interactive ]] || storage_environment="arch-hyprland-interactive"
storage_args=(--source-root "$source_root" --environment "$storage_environment" --run "$run_id"
    vm --image "$image" --seed "$seed")
[[ "$persistent" -eq 0 ]] || storage_args+=(--persistent)
TMPDIR="$(python3 "$source_root/tools/development_storage.py" "${storage_args[@]}")" || {
    echo "native VM dedicated storage is unavailable or unsafe" >&2
    exit 2
}
export TMPDIR

serial_args=()
if ((host_key_serial)); then
    # The seed belongs to the checked, private, run-specific VM directory.
    # Refuse reuse, including a dangling symlink, before opening the UART.
    serial="$seed.hostkey"
    [[ ! -e "$serial" && ! -L "$serial" && "$serial" != *,* ]] || exit 1
    (
        umask 077
        set -C
        : >"$serial"
    )
    serial_args=(-serial "file:$serial")
fi

launcher=("$qemu")
if [[ "$managed_storage" -eq 1 ]]; then
    # Keep the medium out of QEMU's writable snapshot layer. Only the
    # backend exists until trusted provisioning explicitly attaches it.
    launcher=(python3 -I -S "$(dirname "${BASH_SOURCE[0]}")/storage-medium.py" "$qemu")
fi

exec "${launcher[@]}" \
    -machine "q35,accel=$acceleration" \
    -cpu max \
    -m "$memory" \
    -smp "$cpus" \
    -drive "file=$image,if=virtio,format=qcow2" \
    -drive "file=$seed,if=virtio,format=raw,readonly=on" \
    -vga none \
    -device pcie-root-port,id=linura-qualification-gpu-port,bus=pcie.0,addr=0x2,chassis=1 \
    "${gpu_args[@]}" \
    -nic "user,model=virtio-net-pci,mac=$nic_mac,hostfwd=tcp:127.0.0.1:$ssh_port-:22" \
    "${display_args[@]}" \
    "${qmp_args[@]}" \
    -serial mon:stdio "${serial_args[@]}" \
    "${snapshot_args[@]}"
