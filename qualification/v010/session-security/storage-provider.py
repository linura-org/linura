"""Install a guarded provider only on a fresh, disconnected S21 guest snapshot."""

import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time

PROVIDER = Path("/usr/lib/udisks2/udisksd")
MARKER = Path("/etc/linura-qualification/s21-storage-provider")
INPUT = Path("/opt/linura-s21-provider")
ARCHIVE = "udisks-2.11.2.tar.bz2"
PIN = "18630a8aad806bea0bc626ce97e71e50ec82c742956ac1c834a4275f8f22207b"
ARCHIVE_SIZE = 1977535
# Compressed sizes and SHA-256 from the pinned 2026-09-16 core and extra databases.
PACKAGES = {
    "glib2-devel-2.88.3-1-x86_64.pkg.tar.zst": (
        167480,
        "07c1434a09e2267377bce44ce52a2c280175cc0bce4c5b5ef8c728255e8f49f0",
    ),
    "python-packaging-26.3-1-any.pkg.tar.zst": (
        263904,
        "b6020d9f99a21fe3b209c7e4253c33ba36e644e8d75a9cac6af5ca0fe4fb1e6c",
    ),
}
BUILD_ONLY = {"glib2-devel": "2.88.3-1", "python-packaging": "26.3-1"}


def acquire(work: Path, inputs) -> tuple[str, ...]:
    inputs.acquire(
        f"https://github.com/storaged-project/udisks/releases/download/udisks-2.11.2/{ARCHIVE}",
        work / ARCHIVE,
        ARCHIVE_SIZE,
        PIN,
    )
    names = [ARCHIVE]
    for name, (size, pin) in PACKAGES.items():
        package = name.split("-2", 1)[0]
        url = f"{inputs.ORIGIN}/{package[0]}/{package}/{name}"
        inputs.acquire(url, work / name, size, pin)
        inputs.acquire(url + ".sig", work / (name + ".sig"), 16384)
        names.extend((name, name + ".sig"))
    return tuple(names)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_once(base: Path, remaining: int) -> bytes:
    # A transient, unprivileged builder emits one executable on stdout.
    # It cannot write the guest installation or access any storage device.
    with tempfile.TemporaryFile(dir=base) as output:
        subprocess.run(
            [
                "systemd-run",
                "--wait",
                "--collect",
                "--quiet",
                "--pipe",
                "--property=DynamicUser=yes",
                "--property=PrivateNetwork=yes",
                "--property=PrivateDevices=yes",
                "--property=PrivateTmp=yes",
                "--property=ProtectSystem=strict",
                "--property=ProtectHome=yes",
                "--property=NoNewPrivileges=yes",
                "--property=CapabilityBoundingSet=",
                "--property=LimitFSIZE=33554432",
                f"--property=RuntimeMaxSec={remaining}",
                "/usr/bin/python3",
                "-I",
                "-S",
                str(base / "packaging/udisks2/build-provider.py"),
                "--guest-stream",
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=output,
            timeout=remaining + 10,
        )
        output.seek(0)
        image = output.read(32 * 1024**2 + 1)
    if not 1024 <= len(image) <= 32 * 1024**2 or not image.startswith(b"\x7fELF"):
        raise RuntimeError("invalid guarded provider")
    return image


def reproduce(base: Path) -> bytes:
    # Each invocation gets a new unit, private temporary tree and output
    # inode. Both must finish inside the single original builder budget.
    deadline = time.clock_gettime(time.CLOCK_BOOTTIME) + 960
    image = build_once(base, 960)
    remaining = int(deadline - time.clock_gettime(time.CLOCK_BOOTTIME))
    if not 0 < remaining <= 960:
        raise RuntimeError("guarded provider build deadline expired")
    repeated = build_once(base, remaining)
    if time.clock_gettime(time.CLOCK_BOOTTIME) >= deadline or image != repeated:
        raise RuntimeError("guarded provider build not reproduced within deadline")
    return image


def build_in_snapshot(guest, base: Path) -> bytes:
    # The disconnected snapshot is discarded on any failure. Do not remove
    # pre-existing packages or publish a daemon against a changed runtime.
    before = guest.command("/usr/bin/pacman", "-Q").splitlines()
    if not before or any(row.partition(" ")[0] in BUILD_ONLY for row in before):
        raise RuntimeError("unexpected provider build tools in runtime")
    subprocess.run(
        ["pacman", "-U", "--noconfirm", *PACKAGES], cwd=INPUT, check=True, timeout=60
    )
    expected = before + [f"{name} {version}" for name, version in BUILD_ONLY.items()]
    if sorted(guest.command("/usr/bin/pacman", "-Q").splitlines()) != sorted(expected):
        raise RuntimeError("unexpected provider build package changes")
    image = reproduce(base)
    subprocess.run(["pacman", "-R", "--noconfirm", *BUILD_ONLY], check=True, timeout=60)
    if guest.command("/usr/bin/pacman", "-Q").splitlines() != before:
        raise RuntimeError("provider build changed the pinned runtime")
    return image


def install(guest) -> None:
    guest.require_storage_snapshot()
    if (
        MARKER.exists()
        or MARKER.is_symlink()
        or any(Path("/sys/bus/usb/devices").glob("[0-9]*-[1-9]*"))
    ):
        raise RuntimeError("guarded provider requires a fresh disconnected guest")
    guest.require_root_file(PROVIDER)
    account = guest.SOURCE_ROOT / "packaging/sysusers.d/linura-authority.conf"
    guest.require_root_file(account)
    guest.command("systemd-sysusers", str(account))
    if guest.command("pacman", "-Q", "udisks2") != "udisks2 2.11.2-1":
        raise RuntimeError("unsupported provider substrate")
    for name, (size, pin) in {**PACKAGES, ARCHIVE: (ARCHIVE_SIZE, PIN)}.items():
        guest.require_root_file(INPUT / name)
        if (INPUT / name).stat().st_size != size or digest(INPUT / name) != pin:
            raise RuntimeError("native provider input changed")
        if name in PACKAGES:
            guest.require_root_file(INPUT / (name + ".sig"))
    # Recheck detached signatures against the guest's normal pacman keyring.
    for name in PACKAGES:
        subprocess.run(
            ["pacman-key", "--verify", name + ".sig", name],
            cwd=INPUT,
            check=True,
            timeout=15,
        )
    with tempfile.TemporaryDirectory(prefix="s21-provider-", dir="/run") as tmp:
        base = Path(tmp)
        for file in (
            "packaging/udisks2/build-provider.py",
            "packaging/udisks2/linura-ingress.h",
            "packaging/udisks2/linura-filesystem.h",
            "packaging/udisks2/storage-fence.h",
            "qualification/v010/session-security/storage-ingress.c",
        ):
            source = guest.SOURCE_ROOT / file
            guest.require_root_file(source)
            (base / file).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, base / file)
            (base / file).chmod(0o644)
        shutil.copyfile(INPUT / ARCHIVE, base / ARCHIVE)
        (base / ARCHIVE).chmod(0o644)
        for directory in base.rglob("*"):
            if directory.is_dir():
                directory.chmod(0o755)
        base.chmod(0o755)
        image = build_in_snapshot(guest, base)
        # No builder may retain a writable descriptor for the published inode.
        with tempfile.NamedTemporaryFile(dir=PROVIDER.parent, delete=False) as fresh:
            staged = Path(fresh.name)
            try:
                fresh.write(image)
                fresh.flush()
                os.fsync(fresh.fileno())
                staged.chmod(0o755)
                guest.require_root_file(staged)
                with MARKER.open("x", encoding="ascii") as marker:
                    marker.write(digest(staged) + "\n")
                os.replace(staged, PROVIDER)
            finally:
                staged.unlink(missing_ok=True)
    os.sync()


def attest(guest) -> str:
    guest.require_root_file(PROVIDER)
    guest.require_root_file(MARKER)
    expected = digest(PROVIDER)
    pid = guest.command(
        "systemctl", "show", "--property=MainPID", "--value", "udisks2.service"
    )
    if (
        not pid.isdecimal()
        or int(pid) <= 1
        or MARKER.read_bytes() != (expected + "\n").encode()
    ):
        raise RuntimeError("guarded provider installation changed")
    path = Path(f"/proc/{pid}/exe")
    if not stat.S_ISREG(path.stat().st_mode) or not path.samefile(PROVIDER):
        raise RuntimeError("guarded provider replaced")
    return expected
