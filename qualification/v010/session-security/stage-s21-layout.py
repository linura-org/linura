#!/usr/bin/env python3
"""Install one digest-pinned S21 runtime bundle in a fresh disposable guest."""

from __future__ import annotations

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


MARKER = Path("/etc/linura-qualification/s21-stage-sha256")
LIMIT = 512 * 1024 * 1024
DESTINATIONS = {
    "source": Path("/opt/linura-source"),
    "candidate": Path("/opt/linura-s21-candidate"),
    "release": Path("/tmp/linura-s17-binaries"),
    "authority": Path("/opt/linura-s21-authority"),
}


STORAGE_DESTINATIONS = {
    "provider": Path("/opt/linura-s21-provider"),
    "worker": Path("/opt/linura-s21-backlight"),
    "source": DESTINATIONS["source"],
    "candidate": DESTINATIONS["candidate"],
    # The storage snapshot reboots after staging. Never use guest tmpfs.
    "release": Path("/opt/linura-s21-storage-binaries"),
}


def expected_digest() -> str:
    if (
        os.geteuid() != 0
        or os.uname().nodename != "linura-v010-shell"
        or subprocess.check_output(
            ["/usr/bin/systemd-detect-virt", "--vm"], timeout=2
        ).strip()
        not in {b"qemu", b"kvm"}
        or b"ID=arch\n" not in Path("/etc/os-release").read_bytes()
    ):
        raise RuntimeError("S21 layout staging requires the disposable Arch guest")
    for parent in (MARKER.parent, MARKER.parent.parent):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("S21 layout stage pin is not root immutable")
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(MARKER, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        raw = stream.read(66)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_nlink != 1
        or info.st_mode & 0o022
        or re.fullmatch(rb"[0-9a-f]{64}\n", raw) is None
        or raw == b"0" * 64 + b"\n"
    ):
        raise RuntimeError("S21 layout stage digest is unavailable")
    return raw[:-1].decode("ascii")


def extract_bundle(
    bundle: tarfile.TarFile, root: Path, *, storage: bool = False
) -> None:
    destinations = STORAGE_DESTINATIONS if storage else DESTINATIONS
    """Accept only regular nodes with bounded relative canonical names."""
    seen = set()
    content_bytes = 0
    for member in bundle:
        name = member.name
        path = PurePosixPath(name)
        if (
            len(seen) >= 8192
            or not 0 < len(name) <= 1024
            or path.is_absolute()
            or not path.parts
            or path.parts[0] not in destinations
            or "." in path.parts
            or ".." in path.parts
            or path.as_posix() != name.rstrip("/")
            or path in seen
            or not (member.isdir() or member.isreg())
            or member.sparse is not None
            or member.size < 0
            or len(path.parts) == 1
            and not member.isdir()
        ):
            raise RuntimeError("S21 staging bundle contains an unsupported member")
        seen.add(path)
        content_bytes += member.size
        if content_bytes > LIMIT:
            raise RuntimeError("S21 staging bundle contains excessive data")
        member.uid = member.gid = 0
        member.uname = member.gname = "root"
        member.mode &= 0o755
        bundle.extract(member, root, filter="data")
    if set(entry.name for entry in root.iterdir()) != set(destinations):
        raise RuntimeError("S21 staging bundle is incomplete")


def stage(*, storage: bool = False) -> None:
    pin = expected_digest()
    destinations = STORAGE_DESTINATIONS if storage else DESTINATIONS
    for path in destinations.values():
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise RuntimeError("S21 runtime staging requires a fresh disposable guest")
    with tempfile.TemporaryDirectory(prefix=".linura-s21-stage-", dir="/opt") as work:
        root = Path(work) / "payload"
        root.mkdir(mode=0o700)
        with tempfile.TemporaryFile(dir=work) as archive:
            digest = hashlib.sha256()
            size = 0
            while chunk := sys.stdin.buffer.read(1024 * 1024):
                size += len(chunk)
                if size > LIMIT:
                    raise RuntimeError("S21 staging upload exceeds its bound")
                digest.update(chunk)
                archive.write(chunk)
            if size == 0 or digest.hexdigest() != pin:
                raise RuntimeError(
                    "S21 staging upload sha256 differs from the seed pin"
                )
            archive.seek(0)
            with tarfile.open(fileobj=archive, mode="r:") as bundle:
                extract_bundle(bundle, root, storage=storage)
        for name, path in destinations.items():
            if storage or name != "release":
                (root / name).rename(path)
                continue
            # Debian/Arch guests may mount /tmp on tmpfs. Create a private
            # sibling on that filesystem and publish the verified files there.
            with tempfile.TemporaryDirectory(
                prefix=".linura-s21-release-", dir="/tmp"
            ) as staging:
                copied = Path(staging) / name
                shutil.copytree(root / name, copied)
                copied.chmod(0o700)
                copied.rename(path)


if __name__ == "__main__":
    try:
        if sys.argv[1:] not in ([], ["--storage"]):
            raise RuntimeError("unknown staging profile")
        stage(storage=bool(sys.argv[1:]))
    except (
        OSError,
        ValueError,
        RuntimeError,
        tarfile.TarError,
        subprocess.SubprocessError,
    ) as error:
        raise SystemExit(f"S21 runtime staging refused: {error}") from None
