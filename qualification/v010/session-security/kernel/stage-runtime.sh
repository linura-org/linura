#!/usr/bin/bash
# Derive a disposable runtime image from verified stock substrate bytes and
# this attempt's exact kernel build. Never modify the reusable stock image.
set -euo pipefail
umask 077

: "${SOURCE_SHA:?}" "${PREPARED_IMAGE:?}" "${PREPARED_IMAGE_SHA256:?}"
: "${LINURA_RUN_ID:?}" "${LINURA_VM_DIR:?}" "${LINURA_WORK_DIR:?}" "${QUALIFICATION_NIC_MAC:?}"
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ && "$PREPARED_IMAGE_SHA256" =~ ^[0-9a-f]{64}$ ]]
[[ "$QUALIFICATION_NIC_MAC" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]]
test "$(git rev-parse HEAD)" = "$SOURCE_SHA"
test -z "$(git status --porcelain --untracked-files=normal)"
python3 tools/development_storage.py --environment arch-hyprland-runtime \
    check --role temporary --path "$LINURA_WORK_DIR" >/dev/null
python3 tools/development_storage.py --environment arch-hyprland-runtime \
    check --role vm --path "$LINURA_VM_DIR" >/dev/null
[[ "$PREPARED_IMAGE" == "$LINURA_VM_DIR/arch-v010-shell-prepared.qcow2" &&
   -f "$PREPARED_IMAGE" && ! -L "$PREPARED_IMAGE" ]]
printf '%s  %s\n' "$PREPARED_IMAGE_SHA256" "$PREPARED_IMAGE" | sha256sum --strict --check >&2

candidate="$LINURA_WORK_DIR/s21-kernel-candidate"
output="$LINURA_VM_DIR/s21-kernel-prepared.qcow2"
report="$LINURA_WORK_DIR/s21-kernel-runtime.json"
[[ ! -e "$output" && ! -L "$output" && ! -e "$report" && ! -L "$report" ]]
work=$(mktemp -d "$LINURA_WORK_DIR/s21-kernel-stage.XXXXXXXX")
disks=$(mktemp -d "$LINURA_VM_DIR/s21-kernel-stage.XXXXXXXX")
vm_pid=""
cleanup() {
    if [[ -n "$vm_pid" ]] && kill -0 "$vm_pid" 2>/dev/null; then
        kill "$vm_pid"
        wait "$vm_pid" || true
    fi
    rm -rf -- "$work" "$disks"
}
trap cleanup EXIT

ssh-keygen -q -t ed25519 -N '' -f "$work/login"
ssh-keygen -q -t ed25519 -N '' -f "$work/host"
printf '[127.0.0.1]:2224 %s\n' "$(cat "$work/host.pub")" > "$work/known-hosts"
python3 - "$work" "$candidate" "$SOURCE_SHA" <<'PY'
import base64
import json
from pathlib import Path
import subprocess
import sys

from tools import arch_qualification_package_inputs as inputs
from tools import hyprland_display_build as build

working, candidate = map(Path, sys.argv[1:3])
source_sha = sys.argv[3]
build_id = build.verify_kernel_candidate(candidate, source_sha)
archive = inputs.digest(candidate / "s21-kernel.tar.zst")
kernel = (candidate / "kernel-image.sha256").read_text(encoding="ascii").split()[0]
installer = "/usr/local/libexec/linura-s21-kernel-stage.py"
program = subprocess.check_output(
    ["/usr/bin/git", "show", f"{source_sha}:{build.KERNEL_SOURCE}/install.py"], timeout=5
)
marker = f"LNKI:1\n{source_sha}\n{archive}\n{kernel}\n".encode("ascii")

def root_file(path, payload):
    return dict(path=path, owner="root:root", permissions="0600", encoding="base64",
                content=base64.b64encode(payload).decode("ascii"))

config = {
    "users": [{"name": "linura", "shell": "/bin/bash", "lock_passwd": True,
               "sudo": [f"ALL=(root) NOPASSWD: /usr/bin/python3 -I -S {installer}"],
               "ssh_authorized_keys": [(working / "login.pub").read_text().strip()]}],
    "ssh_pwauth": False,
    "disable_root": True,
    "ssh_publish_hostkeys": {"enabled": False},
    "ssh_deletekeys": True,
    "ssh_keys": {"ed25519_private": (working / "host").read_text(),
                 "ed25519_public": (working / "host.pub").read_text()},
    "write_files": [root_file(installer, program),
                    root_file("/etc/linura-qualification/s21-kernel-install", marker)],
}
(working / "user-data").write_text("#cloud-config\n" + json.dumps(config) + "\n")
(working / "build-id").write_text(build_id + "\n", encoding="ascii")
PY

printf 'instance-id: linura-s21-kernel-%s\nlocal-hostname: linura-s21-kernel-install\n' "$SOURCE_SHA" > "$work/meta-data"
cat > "$work/network-config" <<EOF
version: 2
renderer: networkd
ethernets:
  qualification:
    match:
      macaddress: "$QUALIFICATION_NIC_MAC"
    set-name: eth0
    dhcp4: true
EOF
cloud-localds --network-config="$work/network-config" "$disks/seed.img" "$work/user-data" "$work/meta-data"
qemu-img create -f qcow2 -F qcow2 -b "$PREPARED_IMAGE" "$disks/stage.qcow2" >/dev/null

echo 'S21 kernel starting disposable image preparation' >&2
bash qualification/v010/shell-runtime/start-vm.sh --run-id "$LINURA_RUN_ID" \
    --mode automated --display none --persistent --acceleration kvm \
    --image "$disks/stage.qcow2" --seed "$disks/seed.img" --memory 4096 --cpus 4 \
    --nic-mac "$QUALIFICATION_NIC_MAC" --ssh-port 2224 > "$work/qemu.log" 2>&1 </dev/null &
vm_pid=$!
guest=(/usr/bin/ssh -F /dev/null -i "$work/login" -p 2224 \
    -o BatchMode=yes -o IdentitiesOnly=yes -o IdentityAgent=none \
    -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null \
    -o "UserKnownHostsFile=$work/known-hosts" -o UpdateHostKeys=no \
    -o ConnectTimeout=3 linura@127.0.0.1)
deadline=$((SECONDS + 300))
until timeout --kill-after=1s 5s "${guest[@]}" true >/dev/null 2>&1; do
    if ! kill -0 "$vm_pid" || ((SECONDS >= deadline)); then
        echo 'S21 kernel image guest failed authenticated SSH readiness' >&2
        exit 1
    fi
    sleep 1
done
timeout --kill-after=2s 180s "${guest[@]}" 'cloud-init status --wait' >/dev/null 2>&1
echo 'S21 kernel installing verified image and matching modules' >&2
status=0
timeout --kill-after=3s 360s "${guest[@]}" \
    'sudo -n /usr/bin/python3 -I -S /usr/local/libexec/linura-s21-kernel-stage.py' \
    < "$candidate/s21-kernel.tar.zst" > "$work/install.log" 2>&1 || status=$?
if [[ "$status" != 0 && "$status" != 255 ]] ||
   ! grep -qx 'S21 kernel prepared image synced' "$work/install.log"; then
    echo "S21 kernel image installer refused or did not sync (exit $status)" >&2
    exit 1
fi
deadline=$((SECONDS + 90))
while kill -0 "$vm_pid" 2>/dev/null; do
    ((SECONDS < deadline)) || exit 1
    sleep 1
done
wait "$vm_pid"
vm_pid=""

qemu-img check -f qcow2 "$disks/stage.qcow2" >&2
qemu-img convert -f qcow2 -O qcow2 "$disks/stage.qcow2" "$disks/complete.qcow2"
qemu-img check -f qcow2 "$disks/complete.qcow2" >&2
printf '%s  %s\n' "$PREPARED_IMAGE_SHA256" "$PREPARED_IMAGE" | sha256sum --strict --check >&2
mv --no-clobber --no-target-directory -- "$disks/complete.qcow2" "$output"
[[ ! -e "$disks/complete.qcow2" ]]
python3 - "$output" "$report" "$work/build-id" "$SOURCE_SHA" "$PREPARED_IMAGE_SHA256" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

image, output, build = map(Path, sys.argv[1:4])
with image.open("rb") as stream:
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
with output.open("x", encoding="ascii") as stream:
    json.dump({"source_sha": sys.argv[4], "stock_image_sha256": sys.argv[5],
               "prepared_image_sha256": digest, "kernel_build_id": build.read_text().strip()}, stream)
    stream.write("\n")
PY
echo 'S21 kernel derived runtime prepared for cold boot' >&2
