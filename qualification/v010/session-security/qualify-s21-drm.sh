#!/usr/bin/bash
set -euo pipefail
umask 077

# Each invocation boots a fresh snapshot-only KVM guest for one case.
: "${SOURCE_SHA:?}" "${PREPARED_IMAGE:?}" "${PREPARED_IMAGE_SHA256:?}"
: "${LINURA_VM_DIR:?}" "${LINURA_WORK_DIR:?}" "${QUALIFICATION_NIC_MAC:?}"
case_id="${1:-kernel-connector}"
[[ "$case_id" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]] || exit 2
layout_scope=()
if [[ $# == 2 && "$case_id" == unlocked-two-output-apply-keep &&
    ("$2" == --diagnostic-unlocked || "$2" == --diagnostic-ordinary-release) ]]; then
    layout_scope+=("$2")
else
    [[ $# -le 1 ]]
fi
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ && "$PREPARED_IMAGE_SHA256" =~ ^[0-9a-f]{64}$ ]]
[[ "$QUALIFICATION_NIC_MAC" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]]
test "$(git rev-parse HEAD)" = "$SOURCE_SHA"
[[ -z "$(git status --porcelain --untracked-files=normal)" ]]
if [[ "$case_id" == kernel-connector ]]; then
    bundle_sha=""
else
    case_inventory="$(python3 -I -S qualification/v010/session-security/qualify-s21-layout.py --list-cases)"
    grep -Fxq -- "$case_id" <<<"$case_inventory" || exit 2
    : "${S21_STAGE_BUNDLE:?}"
    [[ "$S21_STAGE_BUNDLE" == "$LINURA_WORK_DIR/s21-layout-bundle.tar" &&
        -f "$S21_STAGE_BUNDLE" && ! -L "$S21_STAGE_BUNDLE" ]]
    test "$(stat -c '%u:%h:%a' "$S21_STAGE_BUNDLE")" = "$(id -u):1:600"
    (($(stat -c '%s' "$S21_STAGE_BUNDLE") <= 512 * 1024 * 1024))
    bundle_sha="$(sha256sum "$S21_STAGE_BUNDLE" | cut -d' ' -f1)"
    [[ "$bundle_sha" =~ ^[0-9a-f]{64}$ ]]
fi
python3 tools/development_storage.py --environment arch-hyprland-runtime \
    check --role temporary --path "$LINURA_WORK_DIR" >/dev/null
python3 tools/development_storage.py --environment arch-hyprland-runtime \
    check --role vm --path "$LINURA_VM_DIR" >/dev/null
development_cow="${LINURA_S21_DEVELOPMENT_COW:-0}"
trace_args=()
if [[ "$development_cow" == 1 ]]; then
    [[ "${GITHUB_ACTIONS:-}" != true ]]
    : "${LINURA_VM_BASE_DIR:?}"
    [[ "$PREPARED_IMAGE" == "$LINURA_VM_BASE_DIR/arch-v010-shell-prepared.qcow2" ]]
    test "$(stat -c '%u:%h:%a' "$PREPARED_IMAGE")" = "$(id -u):1:400"
    trace_args=(--trace-ordinary)
else
    [[ "$development_cow" == 0 ]]
    [[ "$PREPARED_IMAGE" == "$LINURA_VM_DIR/arch-v010-shell-prepared.qcow2" ]]
fi
[[ -f "$PREPARED_IMAGE" && ! -L "$PREPARED_IMAGE" ]]
printf '%s  %s\n' "$PREPARED_IMAGE_SHA256" "$PREPARED_IMAGE" | sha256sum --check --strict >&2

working="$(mktemp -d "$LINURA_WORK_DIR/s21-drm.XXXXXX")"
disks="$(mktemp -d "$LINURA_VM_DIR/s21-drm.XXXXXX")"
scratch="$(mktemp -d /tmp/linura-s21-drm.XXXXXX)"
vm_pid=""
bus_pid=""
progress_pid=""
stop_progress() {
    if [[ -n "$progress_pid" ]]; then
        kill "$progress_pid" 2>/dev/null || true
        wait "$progress_pid" 2>/dev/null || true
        progress_pid=""
    fi
}
cleanup() {
    stop_progress
    if [[ -n "$vm_pid" ]]; then
        kill "$vm_pid" 2>/dev/null || true
        wait "$vm_pid" 2>/dev/null || true
    fi
    if [[ -n "$bus_pid" ]]; then
        kill "$bus_pid" 2>/dev/null || true
        wait "$bus_pid" 2>/dev/null || true
    fi
    # All files in these directories were created by this invocation. In
    # particular, do not retain the guest host key or its cloud-init seed.
    rm -f -- "$working"/{user-data,meta-data,network-config,login,login.pub,host,host.pub,known-hosts,qemu.log,bootstrap.json,cloud-status.json}
    rm -f -- "$disks"/{disk.qcow2,seed.img}
    rm -f -- "$scratch"/{display.sock,qmp.sock}
    rmdir -- "$working" "$disks" "$scratch"
}
trap cleanup EXIT

image="$disks/disk.qcow2"
seed="$disks/seed.img"
if [[ "$development_cow" == 1 ]]; then
    # start-vm.sh requires -snapshot in s21-display mode. QEMU writes only
    # to its per-process overlay on guarded storage.
    image="$PREPARED_IMAGE"
else
    cp --reflink=auto -- "$PREPARED_IMAGE" "$image"
    printf '%s  %s\n' "$PREPARED_IMAGE_SHA256" "$image" | sha256sum --check --strict >&2
fi
ssh-keygen -q -t ed25519 -N '' -f "$working/login"
ssh-keygen -q -t ed25519 -N '' -f "$working/host"
printf '[127.0.0.1]:2223 %s\n' "$(cat "$working/host.pub")" >"$working/known-hosts"

progress_action=display-progress
if [[ "${layout_scope[0]-}" == --diagnostic-ordinary-release || "$development_cow" == 1 ]]; then
    progress_action=display-polkit-progress
fi

python3 -I -S - "$working" "$SOURCE_SHA" "$bundle_sha" "$case_id" "$progress_action" <<'PY'
import base64
import json
import subprocess
import sys
from pathlib import Path

work = Path(sys.argv[1])
sha = sys.argv[2]
bundle = sys.argv[3]
case = sys.argv[4]
root = Path('qualification/v010/session-security')
observer = f'/opt/linura-source/{root}/s21_drm_connectors.py'

def root_file(path, payload):
    return dict(path=path, owner='root:root', permissions='0644',
                encoding='base64', content=base64.b64encode(payload).decode('ascii'))

files = [root_file('/etc/linura-qualification/s21-source-sha', f'{sha}\n'.encode('ascii'))]
sudo = [f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S {observer}']
if bundle:
    installer = '/usr/local/libexec/linura-s21-stage.py'
    helper = root / 'stage-s21-layout.py'
    payload = subprocess.check_output(['/usr/bin/git', 'show', f'{sha}:{helper}'], timeout=5)
    files += [root_file(installer, payload), root_file('/etc/linura-qualification/s21-stage-sha256', f'{bundle}\n'.encode('ascii'))]
    sudo += [f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S {command}' for command in (
        installer,
        observer + ' observe-scanout',
        f'/opt/linura-source/{root}/provision-native-session.py --s21-display',
        f'/opt/linura-source/{root}/check-native-session.py',
        f'/opt/linura-source/{root}/native-auth-fixture.py set-response',
        f'/opt/linura-source/{root}/native-auth-fixture.py clear-response',
        f'/opt/linura-source/{root}/native-auth-fixture.py display-diagnostics',
        f'/opt/linura-source/{root}/native-auth-fixture.py {sys.argv[5]}',
        f'/opt/linura-source/{root}/native-assistive-fixture.py locked',
        f'/opt/linura-source/{root}/native-assistive-fixture.py display-review',
        f'/opt/linura-source/{root}/native-assistive-fixture.py display-prompt',
    )]
    if case in ('root-only-kept-adoption', 'archive-storage-full-refusal'):
        sudo.extend(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/{name}' for name in (
            'replace-s21-protection.py',
            'observe-s21-archive.py',
        ))
    if case == 'archive-storage-full-refusal':
        sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/observe-s21-archive.py hold-recovery-read')
        sudo.extend(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py {fault}' for fault in (
            'archive-store', 'archive-full', 'archive-clear', 'root-crash',
        ))
    if case in ('compositor-loss-original-restoration', 'control-loss-during-original-restoration', 'compositor-replacement-kept-adoption'):
        sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py compositor')
    histories = {
        'control-loss-during-original-restoration': 'restoration-history',
        'control-loss-after-ordinary-current-commit': 'ordinary-current-history',
        'control-loss-before-released-metadata': 'ordinary-final-history',
    }
    if case in histories:
        sudo.extend(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/{action}' for action in (
            'replace-s21-protection.py control', f'observe-s21-archive.py {histories[case]}',
        ))
    if case == 'corrupt-display-journal-cold-start':
        sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py corrupt-journal')
    if case == 'torn-display-journal-cold-start':
        sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py torn-journal')
    if case == 'native-owner-loss-during-apply':
        sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py owner')
    if case == 'stale-display-boot-fence':
        sudo.append('ALL=(root) NOPASSWD: /usr/bin/systemctl start linura-authorityd.service')
    if case == 'replaced-display-authority-build':
        sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py authority-build')
    if case == 'replaced-display-seat':
        sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py seat')
    native_write_cases = {
        'native-write-interrupt-apply': 'apply',
        'native-write-interrupt-restore': 'restore',
        'native-write-interrupt-original-restore': 'original-restore',
    }
    if case in native_write_cases:
        phase = native_write_cases[case]
        sudo.extend(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py native-write-{action} {phase}' for action in ('arm', 'stopped', 'kill'))
        sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/observe-s21-archive.py native-write-history')
        if phase == 'original-restore':
            sudo.append(f'ALL=(root) NOPASSWD: /usr/bin/python3 -I -S /opt/linura-source/{root}/replace-s21-protection.py compositor')
else:
    for name in ('provision-native-session.py', 's21_drm_connectors.py'):
        script = root / name
        payload = subprocess.check_output(['/usr/bin/git', 'show', f'{sha}:{script}'], timeout=5)
        files.append(root_file(f'/opt/linura-source/{script}', payload))

login = dict(name='linura', shell='/bin/bash', lock_passwd=True, sudo=sudo,
             ssh_authorized_keys=[(work / 'login.pub').read_text().strip()])
if bundle:
    login['groups'] = ['wheel', 'video']
config = {
    'users': [login],
    'ssh_pwauth': False,
    'disable_root': True,
    'ssh_publish_hostkeys': dict(enabled=False),
    'ssh_deletekeys': True,
    'ssh_keys': dict(ed25519_private=(work / 'host').read_text(),
                     ed25519_public=(work / 'host.pub').read_text()),
    'write_files': files,
}
if case == 'locked-display-power-and-focus-conflict':
    # The concurrent CLI and scanout probes and the journal reader all use this
    # disposable transport. Keep the stock PAM stack and public-key authentication
    # while keeping these jobs out of the machine-power login inventory.
    # OpenSSH 10.5p1 accepts PAMServiceName in Match but discards it when copying
    # the matched options. Set a global service in this single-account guest.
    # The graphical PAM service still registers the real session with logind.
    files.extend([
        root_file('/etc/ssh/sshd_config.d/00-linura-s21-transport.conf', b'''AllowUsers linura
UsePAM yes
PAMServiceName linura-s21-transport
AuthenticationMethods publickey
DisableForwarding yes
PermitTTY no
PermitUserEnvironment no
'''),
        root_file('/etc/pam.d/linura-s21-transport', b'''auth include sshd
account include sshd
password include sshd
session required pam_env.so conffile=/etc/security/linura-s21-transport.conf readenv=0 user_readenv=0
session include sshd
'''),
        root_file('/etc/security/linura-s21-transport.conf',
                  b'XDG_SESSION_CLASS DEFAULT=none OVERRIDE=none\n'),
    ])
    config['runcmd'] = [['/usr/bin/systemctl', 'try-reload-or-restart', 'sshd.service']]
(work / 'user-data').write_text('#cloud-config\n' + json.dumps(config) + '\n')
PY
printf 'instance-id: linura-s21-drm-%s\nlocal-hostname: linura-v010-shell\n' "$SOURCE_SHA" >"$working/meta-data"
cat >"$working/network-config" <<EOF
version: 2
renderer: networkd
ethernets:
  qualification:
    match:
      macaddress: "$QUALIFICATION_NIC_MAC"
    set-name: eth0
    dhcp4: true
EOF
cloud-localds --network-config="$working/network-config" "$seed" "$working/user-data" "$working/meta-data"

/usr/bin/dbus-daemon --session --nofork --nopidfile --nosyslog \
    --address="unix:path=$scratch/display.sock" >/dev/null 2>&1 &
bus_pid=$!
deadline=$((SECONDS + 2))
until [[ -S "$scratch/display.sock" ]]; do
    kill -0 "$bus_pid" && ((SECONDS < deadline)) || exit 1
    sleep 0.01
done
chmod 0600 -- "$scratch/display.sock"
echo 'S21 starting disposable DRM guest' >&2
bash qualification/v010/shell-runtime/start-vm.sh --mode s21-display \
    --display dbus --acceleration kvm --image "$image" --seed "$seed" \
    --memory 6144 --cpus 4 --nic-mac "$QUALIFICATION_NIC_MAC" --ssh-port 2223 \
    --qmp-socket "$scratch/qmp.sock" --display-bus-socket "$scratch/display.sock" \
    >"$working/qemu.log" 2>&1 </dev/null &
vm_pid=$!

guest_ssh=(/usr/bin/ssh -F /dev/null -i "$working/login" -p 2223
    -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none
    -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null
    -o "UserKnownHostsFile=$working/known-hosts" -o UpdateHostKeys=no
    -o ConnectTimeout=3 linura@127.0.0.1)
deadline=$((SECONDS + 300))
until timeout --kill-after=1s 5s "${guest_ssh[@]}" true >/dev/null 2>&1; do
    if ! kill -0 "$vm_pid" || ((SECONDS >= deadline)); then
        echo 'S21 DRM guest did not reach authenticated SSH readiness' >&2
        exit 1
    fi
    sleep 1
done
if timeout --kill-after=2s 180s "${guest_ssh[@]}" \
    'cloud-init status --wait --format=json' >"$working/cloud-status.json"; then
    echo 'S21 DRM guest cloud-init completed' >&2
else
    status=$?
    # Never retain raw cloud-init diagnostics. They can include seed fields.
    python3 -I -S - "$status" "$working/cloud-status.json" >&2 <<'PY'
import json
import re
import sys

try:
    with open(sys.argv[2], 'rb') as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError()
    details = json.loads(raw)
    state = details.get('extended_status', '')
    if state not in ('degraded done', 'error - done', 'error - running', 'running', 'done', 'disabled'):
        state = 'unclassified'
    modules = sorted(set(re.findall(
        r'\bcc_(?:write_files|ssh|users_groups|set_hostname|update_hostname|growpart|resizefs|bootcmd|runcmd|scripts_user|package_update_upgrade_install)\b',
        raw.decode('utf-8'),
    )))
    print(f'S21 DRM guest cloud-init refused, exit={sys.argv[1]}, state={state}, modules={",".join(modules)}')
except (OSError, ValueError, AttributeError):
    print(f'S21 DRM guest cloud-init refused, exit={sys.argv[1]}, diagnostics unavailable')
PY
    exit "$status"
fi
if [[ "$case_id" == locked-display-power-and-focus-conflict ]] &&
    ! timeout --kill-after=1s 5s "${guest_ssh[@]}" \
        'test "$XDG_SESSION_CLASS" = none && test -z "${XDG_SESSION_ID-}"' >/dev/null 2>&1; then
    echo 'S21 SSH transport session isolation failed' >&2
    exit 1
fi
boot_id="$(timeout --kill-after=1s 5s "${guest_ssh[@]}" 'cat /proc/sys/kernel/random/boot_id')"
[[ "$boot_id" =~ ^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$ ]]
if [[ -n "$bundle_sha" ]]; then
    echo 'S21 staging exact-source native runtime' >&2
    timeout --kill-after=2s 120s "${guest_ssh[@]}" \
        'sudo -n /usr/bin/python3 -I -S /usr/local/libexec/linura-s21-stage.py' <"$S21_STAGE_BUNDLE" >&2
fi
# Surface setup refusal before any console action. The case still takes its
# own original-deadline before/after observations through the fixed observer.
timeout --kill-after=1s 5s "${guest_ssh[@]}" \
    'sudo -n /usr/bin/python3 -I -S /opt/linura-source/qualification/v010/session-security/s21_drm_connectors.py' >/dev/null
echo 'S21 DRM guest observer verified the initial inventory' >&2

report="$(python3 -I -S qualification/v010/session-security/s21_drm_connectors.py hotplug \
    --display-bus-socket "$scratch/display.sock" --qemu-pid "$vm_pid" \
    --ssh-identity "$working/login" --known-hosts "$working/known-hosts" \
    --source-sha "$SOURCE_SHA" --boot-id "$boot_id")"
if [[ -n "$bundle_sha" ]]; then
    echo 'S21 provisioning native owner and compositor' >&2
    timeout --kill-after=5s 1100s "${guest_ssh[@]}" \
        'sudo -n /usr/bin/python3 -I -S /opt/linura-source/qualification/v010/session-security/provision-native-session.py --s21-display' >&2
    timeout --kill-after=5s 120s "${guest_ssh[@]}" \
        'sudo -n /usr/bin/python3 -I -S /opt/linura-source/qualification/v010/session-security/check-native-session.py' >"$working/bootstrap.json"
    echo 'S21 exact-source native session ready' >&2
    timeout --kill-after=1s 245s "${guest_ssh[@]}" \
        "sudo -n /usr/bin/python3 -I -S /opt/linura-source/qualification/v010/session-security/native-auth-fixture.py $progress_action" >&2 &
    progress_pid=$!
    report="$(timeout --kill-after=5s 240s python3 -I -S qualification/v010/session-security/qualify-s21-layout.py \
        --case "$case_id" --display-bus-socket "$scratch/display.sock" --qmp-socket "$scratch/qmp.sock" \
        --qemu-pid "$vm_pid" --ssh-identity "$working/login" --known-hosts "$working/known-hosts" \
        --bootstrap "$working/bootstrap.json" --source-sha "$SOURCE_SHA" --boot-id "$boot_id" "${layout_scope[@]}" "${trace_args[@]}")"
    stop_progress
fi
printf '%s  %s\n' "$PREPARED_IMAGE_SHA256" "$PREPARED_IMAGE" | sha256sum --check --strict >&2
python3 -I -S - "$PREPARED_IMAGE_SHA256" "$bundle_sha" "$report" <<'PY'
import json
import sys

case = json.loads(sys.argv[3])
case['prepared_substrate_sha256'] = sys.argv[1]
if sys.argv[2]:
    case['runtime_bundle_sha256'] = sys.argv[2]
else:
    case['claim'] = 'kernel-connector-connection-only'
print(json.dumps(case, sort_keys=True))
PY
