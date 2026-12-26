"""One-use S21 quarantine boot on an independently provisioned controller.

Install reviewed copies outside the checkout. Never execute PR code on the
controller or place a signing key there. No storage authority or Level A credit.
"""

from __future__ import annotations

from contextlib import ExitStack
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import stat
import subprocess
import sys
import tempfile
import time

CONTROLLER = Path("/usr/lib/linura-s21-qualification")
TRUST = Path("/etc/linura-s21-qualification")
STATE = Path("/var/lib/linura-s21-qualification")
NAMESPACE = "linura-s21-quarantine-kvm-v1"
CMDLINE = (
    "root=/dev/vda rootfstype=ext4 rootflags=noload ro console=ttyS0 "
    "usbcore.authorized_default=0 linura.storage_guard=quarantine-v1 "
    "systemd.mask=serial-getty@ttyS0.service systemd.mask=serial-getty@ttyS1.service "
    "systemd.mask=cloud-init.target"
)
FILES = {
    "vmlinuz-linux": 64 << 20,
    "initramfs-linux.img": 256 << 20,
    "root.ext4": 32 << 30,
}
SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
ENV = {"PATH": "/usr/bin", "LC_ALL": "C"}


def protected(path: Path, *, directory: bool = False) -> None:
    for item in (path, *path.parents):
        info = item.lstat()
        folder = directory or item != path
        if (
            info.st_uid != 0
            or info.st_mode & 0o022
            or not (stat.S_ISDIR if folder else stat.S_ISREG)(info.st_mode)
            or (not folder and info.st_nlink != 1)
        ):
            raise RuntimeError("unprotected controller input")


def read_pin(path: Path) -> bytes:
    protected(path)
    with path.open("rb") as stream:
        value = stream.read(4097)
    if not 0 < len(value) <= 4096:
        raise RuntimeError("invalid deployment pin")
    return value


def module(name: str):
    path = CONTROLLER / (name + ".py")
    protected(path)
    spec = importlib.util.spec_from_file_location(name, path)
    if not spec or not spec.loader:
        raise RuntimeError("missing reviewed deployment component")
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def seal(stack: ExitStack, path: Path, limit: int) -> tuple[int, str]:
    """Only hand the VMM the very objects measured after sealing."""
    fd = os.memfd_create("s21-" + path.name, os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    stack.callback(os.close, fd)
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as src:
        before = os.fstat(src.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise RuntimeError("invalid deployment object")
        zero = bytes(1 << 20)
        remaining = before.st_size
        while remaining:
            block = src.read(min(remaining, len(zero)))
            if not block:
                raise RuntimeError("truncated deployment object")
            if block == zero:
                os.lseek(fd, len(block), os.SEEK_CUR)
            elif os.write(fd, block) != len(block):
                raise RuntimeError("short deployment copy")
            remaining -= len(block)
        if os.fstat(src.fileno()).st_ctime_ns != before.st_ctime_ns:
            raise RuntimeError("deployment changed during staging")
    os.ftruncate(fd, before.st_size)
    fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS)
    if fcntl.fcntl(fd, fcntl.F_GET_SEALS) != SEALS:
        raise RuntimeError("missing immutable boot input")
    os.lseek(fd, 0, os.SEEK_SET)
    with os.fdopen(fd, "rb", closefd=False) as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    os.lseek(fd, 0, os.SEEK_SET)
    return fd, digest


def manifest(epoch: int, source: str, digests: dict[str, str]) -> bytes:
    if (
        not 0 < epoch < 2**63
        or not re.fullmatch("[a-f0-9]{40}", source)
        or source == "0" * 40
        or digests.keys() != FILES.keys()
        or any(not re.fullmatch("[a-f0-9]{64}", v) for v in digests.values())
    ):
        raise RuntimeError("invalid deployment identity")
    fields = dict(
        profile=NAMESPACE, epoch=epoch, source=source, cmdline=CMDLINE, sha256=digests
    )
    return (json.dumps(fields, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "ascii"
    )


def verify(payload: bytes, approved: bytes, signers: Path, signature: Path) -> None:
    if approved != hashlib.sha256(payload).hexdigest().encode("ascii") + b"\n":
        raise RuntimeError("deployment differs from independent approval")
    # No wildcard principals, CAs, multiple signers or fallback namespaces.
    if not re.fullmatch(
        rb'linura-s21 namespaces="'
        + NAMESPACE.encode("ascii")
        + rb'" ssh-ed25519 [A-Za-z0-9+/]{68}\n',
        read_pin(signers),
    ):
        raise RuntimeError("invalid qualification trust anchor")
    read_pin(signature)
    subprocess.run(
        [
            "/usr/bin/ssh-keygen",
            "-Y",
            "verify",
            "-I",
            "linura-s21",
            "-n",
            NAMESPACE,
            "-f",
            str(signers),
            "-s",
            str(signature),
        ],
        env=ENV,
        input=payload,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=5,
        check=True,
    )


def counter(epoch: int) -> bytes:
    raw = str(epoch).encode("ascii")
    return raw + b" " + hashlib.sha256(raw).hexdigest().encode("ascii") + b"\n"


def spend(fd: int, epoch: int) -> None:
    """Hold flock through teardown. Never create, repair or rewind the ledger."""
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    info = os.fstat(fd)
    if (
        not 0 < epoch < 2**63
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1
        or os.pread(fd, 100, 0) != counter(epoch - 1)
    ):
        raise RuntimeError("unavailable or stale deployment epoch")
    value = counter(epoch)
    if os.pwrite(fd, value, 0) != len(value):
        raise RuntimeError("incomplete deployment consumption")
    os.fsync(fd)
    if os.pread(fd, 100, 0) != value:
        raise RuntimeError("deployment consumption uncertain")


def boot_args(
    fds: dict[str, int], qmp: Path, challenge: str, backend: str
) -> list[str]:
    return [
        "/usr/bin/qemu-system-x86_64",
        "-no-user-config",
        "-nodefaults",
        "-no-reboot",
        "-machine",
        "q35,accel=kvm",
        "-cpu",
        "max",
        "-m",
        "6144",
        "-smp",
        "4",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "null",
        "-serial",
        "stdio",
        "-nic",
        "none",
        "-kernel",
        f"/proc/self/fd/{fds['vmlinuz-linux']}",
        "-initrd",
        f"/proc/self/fd/{fds['initramfs-linux.img']}",
        "-append",
        CMDLINE + " linura.challenge=" + challenge,
        "-blockdev",
        f"driver=raw,file.driver=file,file.filename=/proc/self/fd/{fds['root.ext4']},node-name=linura-root,read-only=on",
        "-device",
        "virtio-blk-pci,drive=linura-root,id=s21-root",
        "-device",
        "virtio-gpu-pci",
        "-device",
        "virtio-tablet-pci",
        "-device",
        "qemu-xhci,id=linura-s21-storage-usb",
        "-blockdev",
        backend,
        "-qmp",
        f"unix:{qmp},server=on,wait=off",
    ]


def reports(stream, challenge: str, source: str, unique_object):
    """Bound the dedicated second virtual UART. Never relay guest output."""
    pending = bytearray()
    remaining = 1 << 20
    for step in range(5):
        deadline = time.monotonic() + (120 if not step else 30)
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or len(pending) > 16384:
                raise RuntimeError("storage witness deadline or line limit")
            if b"\n" not in pending:
                if not select.select([stream], [], [], left)[0]:
                    raise RuntimeError("storage witness unavailable")
                chunk = os.read(stream.fileno(), min(remaining, 4096))
                if not chunk:
                    raise RuntimeError("storage witness interrupted")
                remaining -= len(chunk)
                pending.extend(chunk)
                continue
            line, _, pending = pending.partition(b"\n")
            marker = b"S21-QUARANTINE "
            if not line.startswith(marker):
                raise RuntimeError("unexpected storage witness traffic")
            report = json.loads(line[len(marker) :], object_pairs_hook=unique_object)
            if (
                report.pop("challenge") != challenge
                or report.pop("source") != source
                or type(report["step"]) is not int
                or report.pop("step") != step
            ):
                raise RuntimeError("storage witness replay")
            yield report
            break


def supervise(guest, wire, qmp: Path, challenge: str, source: str, root: int) -> None:
    readings = reports(guest.stdout, challenge, source, wire.unique_object)
    initial = next(readings)
    if (
        initial.pop("port") is not None
        or initial.pop("generation") is not None
        or set(initial) != {"boot", "uid", "provider", "selector", "record"}
        or not re.fullmatch(
            "[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", initial["boot"]
        )
        or type(initial["uid"]) is not int
        or not 1000 <= initial["uid"] < 60000
        or any(
            not re.fullmatch("[0-9a-f]{64}", initial[k]) or initial[k] == "0" * 64
            for k in ("provider", "selector", "record")
        )
    ):
        raise RuntimeError("unexpected initial quarantine")
    with wire.NativeInput(qmp, expected_pid=guest.pid) as transport:
        disk = f"/proc/self/fd/{root}", os.fstat(root).st_size
        transport.require_storage_boot(guest, *disk)
        wire.exercise_quarantine(transport, guest, initial, lambda _: next(readings))
        transport.require_storage_boot(guest, *disk)


def main() -> None:
    if (
        not sys.flags.isolated
        or not sys.flags.no_site
        or os.geteuid() == 0
        or Path(__file__) != CONTROLLER / "storage_deployment.py"
    ):
        raise RuntimeError("requires independent isolated qualification controller")
    os.umask(0o077)
    protected(Path(__file__))
    protected(STATE, directory=True)
    protected(Path("/usr/bin/ssh-keygen"))
    protected(Path("/usr/bin/qemu-system-x86_64"))
    request = len(sys.argv) == 4 and sys.argv[1] == "--manifest"
    if not request and len(sys.argv) != 1:
        raise RuntimeError("unsupported deployment invocation")
    with ExitStack() as stack:
        fds, digests = {}, {}
        for name, limit in FILES.items():
            path = STATE / name
            protected(path)
            fds[name], digests[name] = seal(stack, path, limit)
        if request:
            sys.stdout.buffer.write(manifest(int(sys.argv[2]), sys.argv[3], digests))
            return
        wire = module("native_input")
        medium = module("storage-medium")
        # Provisioning holds this same lock while changing approval or keys.
        # Serialize the approval read through VMM teardown, even on denial.
        ledger = os.open(STATE / "epoch", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        stack.callback(os.close, ledger)
        fcntl.flock(ledger, fcntl.LOCK_EX | fcntl.LOCK_NB)
        approval = read_pin(TRUST / "approval")
        if not re.fullmatch(rb"[1-9][0-9]{0,18} [0-9a-f]{40} [0-9a-f]{64}\n", approval):
            raise RuntimeError("invalid independent approval")
        epoch_raw, source_raw, approved = approval.split(b" ", 2)
        epoch, source = int(epoch_raw), source_raw.decode("ascii")
        payload = manifest(epoch, source, digests)
        verify(payload, approved, TRUST / "allowed_signers", STATE / "deployment.sig")
        backing, backend = medium.disposable_medium()
        stack.callback(os.close, backing)
        qmp = (
            Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
            / "qmp.sock"
        )
        challenge = secrets.token_hex(32)
        args = boot_args(fds, qmp, challenge, backend)
        spend(ledger, epoch)
        with subprocess.Popen(
            args,
            pass_fds=(*fds.values(), backing),
            env=ENV,
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as guest:
            try:
                supervise(guest, wire, qmp, challenge, source, fds["root.ext4"])
            finally:
                guest.kill()
                guest.wait(timeout=10)
        print(
            "Signed quarantine challenge complete",
            source,
            epoch,
            hashlib.sha256(payload).hexdigest(),
        )


if __name__ == "__main__":
    main()
