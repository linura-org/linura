"""Closed, headless QEMU connector control for disposable S21 Level A guests.

This controls two actual virtio GPU heads through QEMU's SetUIInfo protocol.
It supplies neither Linura authority nor acceptance evidence. The runner must
independently observe guest DRM, native frames, ownership, logind and Root.
No desktop bus, remote address, arbitrary D-Bus method or guest command exists.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import select
import selectors
import stat
import subprocess
import time


BUS = "org.freedesktop.DBus"
BUS_PATH = "/org/freedesktop/DBus"
DISPLAY = "/org/qemu/Display1"
CONSOLE = "org.qemu.Display1.Console"
MAX_REPLY = 4096
MAX_ACTIONS = 64
BUDGET = 2.0
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}


class PrivateDisplayBus:
    """Own one fresh local daemon; never attach to or repair an existing bus."""

    def __init__(self, parent: Path):
        self.path = parent / "display.sock"
        self.process: subprocess.Popen[bytes] | None = None
        self.socket_identity: tuple[int, int] | None = None
        info = parent.lstat()
        if (
            not parent.is_absolute()
            or parent.resolve(strict=True) != parent
            or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700
            or len(os.fsencode(self.path)) > 100
            or re.fullmatch(r"/[A-Za-z0-9_./-]+", str(self.path)) is None
            or self.path.exists()
            or self.path.is_symlink()
        ):
            raise RuntimeError(
                "S21 display bus requires a fresh private runner directory"
            )
        try:
            self.process = subprocess.Popen(
                [
                    "/usr/bin/dbus-daemon",
                    "--session",
                    "--nofork",
                    "--nopidfile",
                    "--nosyslog",
                    f"--address=unix:path={self.path}",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=ENVIRONMENT,
            )
            deadline = time.monotonic() + BUDGET
            while not self.path.exists():
                if self.process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("S21 private display bus did not start")
                time.sleep(0.01)
            item = self.path.lstat()
            if (
                not stat.S_ISSOCK(item.st_mode)
                or item.st_uid != os.getuid()
                or item.st_nlink != 1
            ):
                raise RuntimeError("S21 display bus published an unsupported socket")
            self.socket_identity = (item.st_dev, item.st_ino)
            os.chmod(self.path, 0o600, follow_symlinks=False)
            validate_socket(self.path)
            item = self.path.lstat()
            if (
                item.st_dev,
                item.st_ino,
            ) != self.socket_identity or self.process.poll() is not None:
                raise RuntimeError("S21 private display bus changed during startup")
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=1)
            self.process = None
        # The daemon may unlink its own socket. Never remove a substituted path
        # or use a broad recursive cleanup, including after failed publication.
        if self.socket_identity is not None:
            try:
                item = self.path.lstat()
                if (
                    stat.S_ISSOCK(item.st_mode)
                    and item.st_uid == os.getuid()
                    and item.st_nlink == 1
                    and (item.st_dev, item.st_ino) == self.socket_identity
                ):
                    self.path.unlink()
            except FileNotFoundError:
                pass
            self.socket_identity = None

    def __enter__(self) -> PrivateDisplayBus:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def validate_socket(path: Path) -> None:
    if (
        not path.is_absolute()
        or len(os.fsencode(path)) > 100
        or re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) is None
    ):
        raise RuntimeError("S21 display bus path is unsupported")
    try:
        parent, item = path.parent.lstat(), path.lstat()
        valid = (
            path.parent.resolve(strict=True) == path.parent
            and stat.S_ISDIR(parent.st_mode)
            and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700
            and stat.S_ISSOCK(item.st_mode)
            and item.st_uid == os.getuid()
            and item.st_nlink == 1
            and stat.S_IMODE(item.st_mode) & 0o077 == 0
        )
    except OSError:
        valid = False
    if not valid:
        raise RuntimeError("S21 display bus is not private and runner-owned")


def bounded_command(arguments: list[str], deadline: float) -> str:
    """Limit bytes while reading, as well as total process/read lifetime."""
    if time.monotonic() >= deadline:
        raise RuntimeError("S21 display control deadline expired")
    try:
        with subprocess.Popen(
            arguments,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=ENVIRONMENT,
        ) as process:
            try:
                if process.stdout is None:
                    raise RuntimeError("S21 display control pipe unavailable")
                output = bytearray()
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while selector.get_map():
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise RuntimeError("S21 display control deadline expired")
                        chunk = os.read(
                            process.stdout.fileno(), MAX_REPLY + 1 - len(output)
                        )
                        if not chunk:
                            selector.unregister(process.stdout)
                            break
                        output.extend(chunk)
                        if len(output) > MAX_REPLY:
                            raise RuntimeError(
                                "S21 display control reply exceeds its bound"
                            )
                    # The SSH or busctl reply may close stdout before exiting.
                    # Wait for the same child's exit event under the original
                    # budget and require its status before accepting any bytes.
                    if process.poll() is None:
                        child = os.pidfd_open(process.pid)
                        try:
                            selector.register(child, selectors.EVENT_READ)
                            remaining = deadline - time.monotonic()
                            if remaining <= 0 or not selector.select(remaining):
                                raise RuntimeError(
                                    "S21 display control deadline expired"
                                )
                        finally:
                            os.close(child)
                if time.monotonic() >= deadline or process.poll() != 0:
                    raise RuntimeError("S21 display control was refused")
                return output.decode("ascii").strip()
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=1)
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        raise RuntimeError("S21 display control is unavailable") from None


def _string(text: str) -> str:
    # The protocol's closed identifiers require no D-Bus text escaping.
    match = re.fullmatch(r's "([A-Za-z0-9_:/.-]{1,256})"', text)
    if match is None:
        raise RuntimeError("S21 display identifier is malformed")
    return match[1]


def _unsigned(text: str) -> int:
    match = re.fullmatch(r"u (0|[1-9][0-9]{0,9})", text)
    if match is None or int(match[1]) > 0xFFFFFFFF:
        raise RuntimeError("S21 display integer is malformed")
    return int(match[1])


def _process_identity(pid: int) -> tuple[object, ...]:
    """Pin the actual runner-owned QEMU process and installed immutable image."""
    try:
        process = Path(f"/proc/{pid}")
        with (process / "stat").open("rb") as source:
            status = source.read(4097)
        if len(status) > 4096:
            raise ValueError("oversized process status")
        start = int(status.rsplit(b") ", 1)[1].split()[19])
        executable = Path("/usr/bin/qemu-system-x86_64")
        installed, actual = executable.stat(), (process / "exe").stat()
        if (
            start <= 0
            or process.stat().st_uid != os.getuid()
            or not stat.S_ISREG(installed.st_mode)
            or installed.st_uid != 0
            or installed.st_mode & 0o6022
            or installed.st_nlink != 1
            or not installed.st_mode & stat.S_IXUSR
            or not 0 < installed.st_size <= 512 * 1024 * 1024
            or (actual.st_dev, actual.st_ino) != (installed.st_dev, installed.st_ino)
        ):
            raise ValueError("untrusted process")
        return (
            pid,
            start,
            installed.st_dev,
            installed.st_ino,
            installed.st_mode,
            installed.st_uid,
            installed.st_gid,
            installed.st_size,
            installed.st_mtime_ns,
            installed.st_ctime_ns,
        )
    except (OSError, ValueError, IndexError):
        raise RuntimeError(
            "S21 display requires its actual immutable QEMU process"
        ) from None


@dataclass(frozen=True)
class Console:
    path: str
    head: int
    device: str


class DisplayConsole:
    """An exact live QEMU owner, two heads and a bounded closed action set."""

    def __init__(self, path: Path, qemu_pid: int):
        validate_socket(path)
        if type(qemu_pid) is not int or not 0 < qemu_pid <= 0x7FFFFFFF:
            raise RuntimeError("S21 display process identity is unsupported")
        self.path = path
        item = path.lstat()
        self.socket_identity = (item.st_dev, item.st_ino)
        self.pid = qemu_pid
        self.identity = _process_identity(qemu_pid)
        self.owner = ""
        self.actions = 0
        self.poisoned = False
        self.process = os.pidfd_open(qemu_pid, 0)
        try:
            deadline = time.monotonic() + BUDGET
            self.owner = _string(
                self._bus("GetNameOwner", "s", "org.qemu", deadline=deadline)
            )
            if re.fullmatch(r":[0-9]+\.[0-9]+", self.owner) is None:
                raise RuntimeError("S21 display owner is unsupported")
            self._live(deadline)
            ids = self._property(
                f"{DISPLAY}/VM", "org.qemu.Display1.VM", "ConsoleIDs", deadline
            )
            # No text consoles, unknown heads, duplicate IDs or partial selection.
            if ids != "au 2 0 1":
                raise RuntimeError("S21 display requires exactly two native consoles")
            consoles = []
            for index in (0, 1):
                console = f"{DISPLAY}/Console_{index}"
                if (
                    _string(self._property(console, CONSOLE, "Type", deadline))
                    != "Graphic"
                ):
                    raise RuntimeError("S21 display requires graphical GPU heads")
                head = _unsigned(self._property(console, CONSOLE, "Head", deadline))
                device = _string(
                    self._property(console, CONSOLE, "DeviceAddress", deadline)
                )
                if (
                    head != index
                    or re.fullmatch(r"pci/[A-Za-z0-9_:/.-]{1,96}", device) is None
                ):
                    raise RuntimeError("S21 display head identity is unsupported")
                consoles.append(Console(console, head, device))
            if consoles[0].device != consoles[1].device:
                raise RuntimeError("S21 display heads belong to different GPU devices")
            self.consoles = tuple(consoles)
            self._live(deadline)
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        self.poisoned = True
        if self.process >= 0:
            os.close(self.process)
            self.process = -1

    def __enter__(self) -> DisplayConsole:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _call(self, arguments: list[str], deadline: float) -> str:
        validate_socket(self.path)
        item = self.path.lstat()
        if (item.st_dev, item.st_ino) != self.socket_identity:
            raise RuntimeError("S21 display bus socket was replaced")
        return bounded_command(
            [
                "/usr/bin/busctl",
                f"--address=unix:path={self.path}",
                "--timeout=1",
                "--no-pager",
                *arguments,
            ],
            deadline,
        )

    def _bus(self, method: str, signature: str, value: str, *, deadline: float) -> str:
        if method not in {
            "GetNameOwner",
            "GetConnectionUnixProcessID",
            "GetConnectionUnixUser",
        }:
            raise RuntimeError("unsupported S21 bus identity query")
        return self._call(
            ["call", BUS, BUS_PATH, BUS, method, signature, value], deadline
        )

    def _property(self, path: str, interface: str, name: str, deadline: float) -> str:
        return self._call(["get-property", self.owner, path, interface, name], deadline)

    def _live(self, deadline: float) -> None:
        event = select.poll()
        if self.process < 0 or self.poisoned:
            raise RuntimeError("S21 display control is closed")
        event.register(self.process, select.POLLIN)
        if event.poll(0) or _process_identity(self.pid) != self.identity:
            raise RuntimeError("S21 display QEMU lifetime changed")
        if (
            _string(self._bus("GetNameOwner", "s", "org.qemu", deadline=deadline))
            != self.owner
            or _unsigned(
                self._bus(
                    "GetConnectionUnixProcessID", "s", self.owner, deadline=deadline
                )
            )
            != self.pid
            or _unsigned(
                self._bus("GetConnectionUnixUser", "s", self.owner, deadline=deadline)
            )
            != os.getuid()
        ):
            raise RuntimeError("S21 display bus owner changed")
        if (
            event.poll(0)
            or _process_identity(self.pid) != self.identity
            or time.monotonic() >= deadline
        ):
            raise RuntimeError("S21 display QEMU lifetime or deadline changed")

    def require_disposable_launch(self, deadline: float) -> None:
        """Bind the readback route to the actual private, snapshot-only VM."""
        self._live(deadline)
        try:
            with Path(f"/proc/{self.pid}/cmdline").open("rb") as stream:
                raw = stream.read(8193)
            if not 0 < len(raw) <= 8192 or not raw.endswith(b"\0"):
                raise ValueError("unsupported QEMU arguments")
            args = raw[:-1].decode("ascii").split("\0")
            exact = {
                "-machine": "q35,accel=kvm",
                "-smp": "4",
                "-m": "6144",
                "-display": f"dbus,addr=unix:path={self.path},gl=off",
            }
            if args.count("-snapshot") != 1 or any(
                args.count(option) != 1 or args[args.index(option) + 1] != value
                for option, value in exact.items()
            ):
                raise ValueError("unexpected QEMU launch profile")
            if (
                args.count("-nic") != 1
                or re.fullmatch(
                    r"user,model=virtio-net-pci,mac=(?:[0-9a-fA-F]{2}:){5}"
                    r"[0-9a-fA-F]{2},hostfwd=tcp:127\.0\.0\.1:2223-:22",
                    args[args.index("-nic") + 1],
                )
                is None
            ):
                raise ValueError("unexpected QEMU guest route")
        except (OSError, IndexError, UnicodeError, ValueError):
            raise RuntimeError("S21 DRM requires its disposable KVM guest") from None
        self._live(deadline)

    def require_current(self, deadline: float) -> None:
        self._live(deadline)

    def change(self, action: str, deadline: float | None = None) -> None:
        if action not in {
            "connect-both",
            "disconnect-secondary",
            "reconnect-secondary",
        }:
            raise RuntimeError("unsupported S21 connector action")
        if self.actions >= MAX_ACTIONS or self.poisoned:
            raise RuntimeError("S21 connector action budget is unavailable")
        self.actions += 1
        limit = time.monotonic() + BUDGET
        deadline = limit if deadline is None else min(limit, deadline)
        try:
            self._live(deadline)
            selected = self.consoles if action == "connect-both" else self.consoles[1:]
            for console in selected:
                # Recheck fixed head/device identity; do not select a replacement
                # console because its number, label or geometry happens to match.
                if (
                    _unsigned(self._property(console.path, CONSOLE, "Head", deadline))
                    != console.head
                    or _string(
                        self._property(console.path, CONSOLE, "DeviceAddress", deadline)
                    )
                    != console.device
                    or _string(self._property(console.path, CONSOLE, "Type", deadline))
                    != "Graphic"
                ):
                    raise RuntimeError("S21 display console identity changed")
                values = ["340", "190", str(1280 * console.head), "0", "1280", "720"]
                if action == "disconnect-secondary":
                    values = ["0"] * 6
                result = self._call(
                    [
                        "call",
                        self.owner,
                        console.path,
                        CONSOLE,
                        "SetUIInfo",
                        "qqiiuu",
                        *values,
                    ],
                    deadline,
                )
                if result:
                    raise RuntimeError("S21 connector acknowledgement is malformed")
            self._live(deadline)
        except BaseException:
            # A missing reply is ambiguous. Never retry or manufacture success.
            self.poisoned = True
            raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check-socket",))
    parser.add_argument("socket", type=Path)
    args = parser.parse_args()
    try:
        validate_socket(args.socket)
    except (OSError, RuntimeError):
        raise SystemExit("S21 display bus qualification guard refused") from None
