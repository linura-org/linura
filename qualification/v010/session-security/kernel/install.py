#!/usr/bin/env python3
"""Install the exact candidate into a disposable Arch image before S21 runs."""

import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

RELEASE = "7.2.6-arch2-1-linura-s21"
PREFIX = PurePosixPath("usr/lib/modules") / RELEASE
MARKER = Path("/etc/linura-qualification/s21-kernel-install")
MODULES = Path("/usr/lib/modules")
BOOT = Path("/boot")
KERNEL_ARCHIVE_MAX = 512 * 1024**2


def archive_members(archive: tarfile.TarFile):
    seen = set()
    total = 0
    for member in archive:
        path = PurePosixPath(member.name)
        if (
            path.is_absolute()
            or not path.parts
            or any(part in ("", ".", "..") for part in path.parts)
            or str(path) != member.name
            or path in seen
            or len(seen) >= 32768
            or len(member.name) > 1024
            or not (member.isdir() or member.isreg())
            or not 0 <= member.size <= 64 * 1024**2
        ):
            raise RuntimeError("S21 kernel archive has an unsupported entry")
        seen.add(path)
        total += member.size
        if total > KERNEL_ARCHIVE_MAX:
            raise RuntimeError("S21 kernel archive exceeds its expanded bound")
        if path in PREFIX.parents or path == PREFIX:
            if not member.isdir():
                raise RuntimeError("S21 kernel archive prefix is not a directory")
            continue
        if not path.is_relative_to(PREFIX):
            raise RuntimeError("S21 kernel archive escaped its module release")
        yield member, path.relative_to(PREFIX)


def extract_kernel(payload: Path, destination: Path) -> None:
    with subprocess.Popen(
        ["/usr/bin/zstd", "--quiet", "--decompress", "--stdout", "--", str(payload)],
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
    ) as decoder:
        assert decoder.stdout is not None
        with tarfile.open(fileobj=decoder.stdout, mode="r|") as archive:
            for member, relative in archive_members(archive):
                output = destination / relative
                if member.isdir():
                    output.mkdir(mode=0o755)
                    continue
                reader = archive.extractfile(member)
                if reader is None:
                    raise RuntimeError("S21 module data is missing")
                with reader, output.open("xb") as writer:
                    shutil.copyfileobj(reader, writer, 1024 * 1024)
                if output.stat().st_size != member.size:
                    raise RuntimeError("S21 module data is truncated")
                output.chmod(0o644)
        if decoder.wait(timeout=10) != 0:
            raise RuntimeError("S21 kernel archive decoding failed")


def command(*argv: str, deadline: int) -> None:
    subprocess.run(argv, check=True, timeout=deadline, stdin=subprocess.DEVNULL)


def install() -> None:
    if os.geteuid() != 0 or subprocess.check_output(
        ["/usr/bin/systemd-detect-virt", "--vm"], timeout=5
    ) not in {b"kvm\n", b"qemu\n"}:
        raise RuntimeError("S21 kernel installation requires the disposable VM")
    marker = MARKER.lstat()
    if (
        not stat.S_ISREG(marker.st_mode)
        or marker.st_uid != 0
        or marker.st_mode & 0o022
        or marker.st_nlink != 1
        or marker.st_size != 178
    ):
        raise RuntimeError("S21 kernel install scope is not immutable")
    match = re.fullmatch(
        rb"LNKI:1\n([0-9a-f]{40})\n([0-9a-f]{64})\n([0-9a-f]{64})\n",
        MARKER.read_bytes(),
    )
    if match is None or any(field.strip(b"0") == b"" for field in match.groups()):
        raise RuntimeError("S21 kernel install scope differs")
    _, supplied_archive, supplied_kernel = (
        value.decode("ascii") for value in match.groups()
    )
    target = MODULES / RELEASE
    if target.exists() or target.is_symlink():
        raise RuntimeError("S21 kernel installation requires a fresh module release")
    for name in ("vmlinuz-linux", "initramfs-linux.img"):
        previous = (BOOT / name).lstat()
        if (
            not stat.S_ISREG(previous.st_mode)
            or previous.st_uid != 0
            or previous.st_mode & 0o022
        ):
            raise RuntimeError("S21 guest boot file has another owner or format")
    with tempfile.TemporaryDirectory(prefix=".linura-s21-", dir=MODULES) as working:
        directory = Path(working)
        package = directory / "input.tar.zst"
        digest = hashlib.sha256()
        total = 0
        with package.open("xb") as output:
            while block := sys.stdin.buffer.read(1024 * 1024):
                total += len(block)
                if total > KERNEL_ARCHIVE_MAX:
                    raise RuntimeError("S21 kernel input exceeds its byte limit")
                digest.update(block)
                output.write(block)
        if digest.hexdigest() != supplied_archive:
            raise RuntimeError("S21 kernel input differs from its admitted digest")
        contents = directory / "modules"
        contents.mkdir(mode=0o755)
        extract_kernel(package, contents)
        with (contents / "vmlinuz").open("rb") as kernel:
            if hashlib.file_digest(kernel, "sha256").hexdigest() != supplied_kernel:
                raise RuntimeError("S21 boot kernel differs from its admitted image")
        contents.rename(target)
    command("/usr/bin/depmod", RELEASE, deadline=60)
    with tempfile.TemporaryDirectory(prefix=".linura-s21-", dir=BOOT) as working:
        directory = Path(working)
        shutil.copyfile(target / "vmlinuz", directory / "vmlinuz-linux")
        command(
            "/usr/bin/mkinitcpio",
            "-k",
            RELEASE,
            "-g",
            str(directory / "initramfs-linux.img"),
            deadline=120,
        )
        for name in ("vmlinuz-linux", "initramfs-linux.img"):
            file = directory / name
            file.chmod(0o644)
            with file.open("rb") as stream:
                os.fsync(stream.fileno())
            file.replace(BOOT / name)
    # The next case gets a separate ephemeral seed and key pair. Keep this
    # one-use installation wrapper and its grant out of the prepared disk.
    command("/usr/bin/cloud-init", "clean", "--logs", "--seed", deadline=30)
    for path in (
        Path("/etc/ssh/ssh_host_ed25519_key"),
        Path("/etc/ssh/ssh_host_ed25519_key.pub"),
        Path("/home/linura/.ssh/authorized_keys"),
        Path("/etc/sudoers.d/90-cloud-init-users"),
        Path("/var/lib/dbus/machine-id"),
        MARKER,
        Path(__file__),
    ):
        path.unlink(missing_ok=True)
    Path("/etc/machine-id").write_bytes(b"")
    os.sync()
    print("S21 kernel prepared image synced", flush=True)
    command("/usr/bin/systemctl", "poweroff", deadline=30)


if __name__ == "__main__":
    install()
