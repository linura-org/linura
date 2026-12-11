#!/usr/bin/env bash
# Build a candidate kernel and its matching modules from verified local inputs.
# This builder is for the pinned disposable Arch SDK. It does not install or
# select a boot kernel, or issue any qualification evidence.
set -euo pipefail
umask 077

if [[ $# != 3 || ! "$3" =~ ^([1-9]|1[0-6])$ ]]; then
    echo 'Usage: build.sh <verified-input-directory> <new-output-directory> <jobs 1-16>' >&2
    exit 2
fi
source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd -P)
kernel_inputs=$(realpath -e -- "$1")
output=$(realpath -m -- "$2")
jobs=$3
kernel_path=qualification/v010/session-security/kernel
source_sha=$(git -C "$source_root" rev-parse HEAD)
if [[ "${SOURCE_SHA:-}" != "$source_sha" || "$(uname -m)" != x86_64 ||
      ! -x /usr/bin/pacman || ! -d "$kernel_inputs" || -e "$output" || -L "$2" ]] ||
   ! cmp -s -- "${BASH_SOURCE[0]}" <(git -C "$source_root" show "$source_sha:$kernel_path/build.sh"); then
    echo 'The S21 kernel requires exact source, the Arch x86-64 SDK and a new output directory' >&2
    exit 2
fi

working=$(mktemp -d "$(dirname -- "$output")/.s21-kernel.XXXXXXXX")
trap 'rm -rf -- "$working"' EXIT
mkdir -p "$working/input" "$working/package" "$working/result"
for input in linux-7.2.6.tar.xz linux-v7.2.6-arch2.patch.zst config.x86_64; do
    file="$kernel_inputs/$input"
    [[ -f "$file" && ! -L "$file" && "$(stat -c %s -- "$file")" -le 268435456 ]]
    cp --reflink=auto -- "$file" "$working/input/$input"
done
git -C "$source_root" show "$source_sha:$kernel_path/arch-v7.2.6-display-uevent-observation.patch" \
    > "$working/input/linura.patch"

cd "$working/input"
sha256sum --strict --check <<'EOF'
039aef84f2b0994aeda3f4fcfc3d02ec9d7a9bbb9020ea264c43f446c860f606  linux-7.2.6.tar.xz
366b1efc1a4fa6e39713ae89e006d99b9f790682358b8bc84c784754a9d70b94  linux-v7.2.6-arch2.patch.zst
20605e0c6e894a7598b328798570fc95d16169d0a192feba5d4fba039078e61f  config.x86_64
f9d7067fc9994f3579a4938390878f3a51268896a0c50592927684abc9bb1d9a  linura.patch
EOF
sha256sum linux-7.2.6.tar.xz linux-v7.2.6-arch2.patch.zst config.x86_64 linura.patch \
    > "$working/result/inputs.sha256"
tar --extract --xz --file linux-7.2.6.tar.xz --directory "$working" --no-same-owner
cd "$working/linux-7.2.6"
zstd --quiet --decompress --stdout "$working/input/linux-v7.2.6-arch2.patch.zst" | patch --batch --forward --fuzz=0 -p1
sha256sum --strict --check <<'EOF'
bbcf120ea86f42c74dec10e255a8cd0b3034c9f34cd5bb911fd94015729dd076  lib/kobject_uevent.c
32a49d1e131cd3e852d3ce312b63b9b4abf042a3ef1fe13ba50e295598df0934  kernel/ksysfs.c
665a18ae123aa267d5d43a9629829a51aea4c52ffce38e9fe25e5de3c727defa  include/linux/netdevice.h
892bd3ffa76a44717504fb072f20e14e996357abfb5ab76782a84ebdc00c2d87  net/core/net-sysfs.c
EOF
patch --batch --forward --fuzz=0 -p1 < "$working/input/linura.patch"
cp -- "$working/input/config.x86_64" .config

kbuild() {
    env -i PATH=/usr/bin:/bin LC_ALL=C \
        KBUILD_BUILD_USER=linura KBUILD_BUILD_HOST=arch-s21 \
        KBUILD_BUILD_TIMESTAMP='2026-09-16 00:00:00 UTC' KBUILD_BUILD_VERSION=1 \
        LOCALVERSION=-1-linura-s21 make --no-print-directory "$@"
}
kbuild olddefconfig
# Keep every Arch config symbol and feature value. GCC may add a different
# descriptive build string for the same compiler version and capabilities.
config_values() {
    awk '/^(# )?CONFIG_/ && !/^CONFIG_CC_VERSION_TEXT=/' "$1"
}
cmp -- <(config_values "$working/input/config.x86_64") <(config_values .config)
release=$(kbuild --silent kernelrelease)
[[ "$release" == 7.2.6-arch2-1-linura-s21 ]]
kbuild "--jobs=$jobs" bzImage modules
kbuild "--jobs=$jobs" INSTALL_MOD_PATH="$working/package/usr" INSTALL_MOD_STRIP=1 modules_install
modules="$working/package/usr/lib/modules/$release"
rm -- "$modules/build"
install -m 0644 "$(kbuild --silent image_name)" "$modules/vmlinuz"
printf '%s\n' linux-linura-s21 > "$modules/pkgbase"

cp -- .config "$working/result/kernel.config"
printf '%s\n' "$source_sha" > "$working/result/source-sha"
printf '%s\n' 4498b7f9a5ba741370b6ca880fa047cee00c8d11 > "$working/result/arch-kernel-source-sha"
printf '%s\n' "$release" > "$working/result/kernel-release"
/usr/bin/pacman -Q > "$working/result/build-packages.txt"
(LC_ALL=C readelf --notes vmlinux | awk '/^[[:space:]]*Build ID: / {print $NF}') \
    > "$working/result/kernel-build-id"
build_id=$(cat "$working/result/kernel-build-id")
[[ "$build_id" =~ ^[0-9a-f]{40,64}$ ]]
(cd "$working/package" && sha256sum "usr/lib/modules/$release/vmlinuz") \
    > "$working/result/kernel-image.sha256"
tar --create --zstd --file "$working/result/s21-kernel.tar.zst" --directory "$working/package" usr
cd "$working/result"
sha256sum s21-kernel.tar.zst kernel.config inputs.sha256 build-packages.txt \
    kernel-release kernel-build-id kernel-image.sha256 source-sha arch-kernel-source-sha > SHA256SUMS
mv --no-clobber --no-target-directory -- "$working/result" "$output"
[[ ! -e "$working/result" ]]
