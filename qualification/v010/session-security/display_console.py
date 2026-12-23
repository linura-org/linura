"""Closed, headless QEMU connector control for disposable S21 Level A guests.

This controls two actual virtio GPU heads through QEMU's SetUIInfo protocol.
It supplies neither Linura authority nor acceptance evidence. The runner must
independently observe guest DRM, native frames, ownership, logind and Root.
No desktop bus, remote address, arbitrary D-Bus method or guest command exists.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import ctypes
from dataclasses import dataclass
import os
from pathlib import Path
import re
import secrets
import select
import selectors
import socket
import stat
import subprocess
import sys
import time
from typing import Callable


BUS = "org.freedesktop.DBus"
BUS_PATH = "/org/freedesktop/DBus"
UNIQUE_NAME = r":[1-9][0-9]{0,9}\.(?:0|[1-9][0-9]{0,9})"
IDENTITY_PACKET = 96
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


def _identity_library() -> ctypes.CDLL:
    # The same libdbus as dbus-send. Load it only inside the isolated reader.
    lib = ctypes.CDLL("libdbus-1.so.3")
    ptr, text, integer, uint = (
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_uint32,
    )
    for function, result, *arguments in (
        (lib.dbus_connection_open_private, ptr, text, ptr),
        (lib.dbus_connection_close, None, ptr),
        (lib.dbus_connection_unref, None, ptr),
        (lib.dbus_connection_set_exit_on_disconnect, None, ptr, integer),
        (lib.dbus_connection_set_max_message_size, None, ptr, ctypes.c_long),
        (lib.dbus_bus_register, uint, ptr, ptr),
        (lib.dbus_bus_get_unique_name, text, ptr),
        (lib.dbus_message_new_method_call, ptr, text, text, text, text),
        (lib.dbus_message_append_args, uint, ptr, integer),
        (lib.dbus_connection_send_with_reply_and_block, ptr, ptr, ptr, integer, ptr),
        (lib.dbus_message_unref, None, ptr),
        (lib.dbus_message_get_type, integer, ptr),
        (lib.dbus_message_get_sender, text, ptr),
        (lib.dbus_message_get_destination, text, ptr),
        (lib.dbus_message_get_serial, uint, ptr),
        (lib.dbus_message_get_reply_serial, uint, ptr),
        (lib.dbus_message_get_signature, text, ptr),
        (lib.dbus_message_contains_unix_fds, uint, ptr),
        (lib.dbus_message_get_args, uint, ptr, ptr, integer),
    ):
        function.restype = result
        function.argtypes = arguments
    return lib


def _identity_target(method: str, owner: str) -> str:
    if method == "GetNameOwner":
        return "org.qemu"
    if method in {
        "GetConnectionUnixProcessID",
        "GetConnectionUnixUser",
    } and re.fullmatch(UNIQUE_NAME, owner):
        return owner
    raise RuntimeError("unsupported S21 bus identity query")


def _identity_reply(lib: ctypes.CDLL, path: Path, method: str, owner: str) -> bytes:
    """One private Hello and exactly one typed method. No connection survives."""
    target = _identity_target(method, owner)
    bus = BUS.encode("ascii")
    connection = lib.dbus_connection_open_private(
        b"unix:path=" + os.fsencode(path), None
    )
    if not connection:
        raise RuntimeError("S21 display bus unavailable")
    call = reply = None
    try:
        lib.dbus_connection_set_exit_on_disconnect(connection, 0)
        lib.dbus_connection_set_max_message_size(connection, MAX_REPLY)
        if not lib.dbus_bus_register(connection, None):
            raise RuntimeError("S21 display bus registration failed")
        client = lib.dbus_bus_get_unique_name(connection)
        if (
            not client
            or not re.fullmatch(UNIQUE_NAME.encode(), client)
            or client == owner.encode()
        ):
            raise RuntimeError("S21 display bus client unavailable")
        call = lib.dbus_message_new_method_call(
            bus, BUS_PATH.encode(), bus, method.encode()
        )
        argument = ctypes.c_char_p(target.encode())
        if not call or not lib.dbus_message_append_args(
            call, ord("s"), ctypes.byref(argument), 0
        ):
            raise RuntimeError("S21 display bus query unavailable")
        reply = lib.dbus_connection_send_with_reply_and_block(
            connection, call, 1000, None
        )
        name = method == "GetNameOwner"
        signature = b"s" if name else b"u"
        value = ctypes.c_char_p() if name else ctypes.c_uint32()
        # Hello, NameAcquired, then the return to request 2. Require the exact
        # freshly registered destination as well as the daemon's sender name.
        if (
            not reply
            or lib.dbus_message_get_type(reply) != 2
            or lib.dbus_message_get_sender(reply) != bus
            or lib.dbus_message_get_destination(reply) != client
            or lib.dbus_message_get_serial(call) != 2
            or lib.dbus_message_get_serial(reply) != 3
            or lib.dbus_message_get_reply_serial(reply) != 2
            or lib.dbus_message_get_signature(reply) != signature
            or lib.dbus_message_contains_unix_fds(reply)
            or not lib.dbus_message_get_args(
                reply, None, ord(signature), ctypes.byref(value), 0
            )
        ):
            raise RuntimeError("S21 display bus identity reply is malformed")
        if isinstance(value, ctypes.c_char_p):
            if (
                not value.value
                or not re.fullmatch(UNIQUE_NAME.encode(), value.value)
                or value.value == client
            ):
                raise RuntimeError("S21 display bus owner is malformed")
            return value.value
        return str(value.value).encode("ascii")
    finally:
        if reply:
            lib.dbus_message_unref(reply)
        if call:
            lib.dbus_message_unref(call)
        lib.dbus_connection_close(connection)
        lib.dbus_connection_unref(connection)


def _serve_identities(path: Path, identity: tuple[int, int]) -> None:
    with socket.socket(fileno=0) as channel:
        if channel.family != socket.AF_UNIX or channel.type != socket.SOCK_SEQPACKET:
            raise RuntimeError("S21 private display channel required")
        lib = _identity_library()
        while request := channel.recv(IDENTITY_PACKET + 1):
            if not 16 < len(request) <= IDENTITY_PACKET:
                raise RuntimeError("S21 display identity request is malformed")
            method, owner = request[16:].decode("ascii").split(" ")
            validate_socket(path)
            item = path.lstat()
            if (item.st_dev, item.st_ino) != identity:
                raise RuntimeError("S21 display bus socket was replaced")
            reply = request[:16] + _identity_reply(lib, path, method, owner)
            if channel.send(reply) != len(reply):
                raise RuntimeError("S21 display identity reply failed")


class _IdentityReader:
    """Amortize executable startup only. One request in flight per reader."""

    def __init__(self, path: Path, identity: tuple[int, int]):
        self.channel, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            with (
                child,
                os.fdopen(
                    os.open(__file__, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
                ) as source,
            ):
                if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                    raise RuntimeError("S21 display reader source is unsupported")
                self.process = subprocess.Popen(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        f"/proc/self/fd/{source.fileno()}",
                        "--identity-reader",
                        str(path),
                        str(identity[0]),
                        str(identity[1]),
                    ],
                    pass_fds=(source.fileno(),),
                    stdin=child.fileno(),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    env=ENVIRONMENT,
                )
        except BaseException:
            self.channel.close()
            raise

    def close(self) -> None:
        self.channel.close()
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=1)

    def query(self, method: str, owner: str, deadline: float) -> str:
        def bound() -> None:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self.process.poll() is not None:
                raise RuntimeError("S21 display identity reader expired")
            self.channel.settimeout(remaining)

        try:
            challenge = secrets.token_bytes(16)
            request = challenge + f"{method} {owner}".encode("ascii")
            bound()
            if len(request) > IDENTITY_PACKET or self.channel.send(request) != len(
                request
            ):
                raise RuntimeError("S21 display identity request failed")
            bound()
            reply = self.channel.recv(IDENTITY_PACKET + 1)
            bound()
            if len(reply) > IDENTITY_PACKET or not reply.startswith(challenge):
                raise RuntimeError("S21 display identity challenge failed")
            return reply[16:].decode("ascii")
        except (OSError, RuntimeError, UnicodeError):
            self.close()
            raise RuntimeError("S21 display identity reader unavailable") from None


def bounded_command(
    arguments: list[str],
    deadline: float,
    *,
    refusals: dict[int, str] | None = None,
    scanout: bool = False,
    before_scanout: Callable[[], None] | None = None,
) -> str:
    """Limit bytes while reading, as well as total process/read lifetime."""
    if before_scanout is not None and not scanout:
        raise RuntimeError("S21 display observer requires a scanout request")
    if time.monotonic() >= deadline:
        raise RuntimeError("S21 display control deadline expired")
    try:
        process = subprocess.Popen(
            arguments,
            stdin=subprocess.PIPE if scanout else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=ENVIRONMENT,
        )
        try:
            prefix = b""
            if before_scanout is not None:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("S21 display observer unavailable before step")
                before_scanout()
            if scanout:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(
                        "S21 display observer unavailable before request"
                    )
                # All KMS reads require a fresh challenge. A staged observer
                # receives one only after the step acknowledgement.
                request = secrets.token_hex(16).encode("ascii")
                assert process.stdin is not None
                process.stdin.write(request)
                process.stdin.close()
                prefix = request + b"\n"
            limit = MAX_REPLY + len(prefix)
            if process.stdout is None:
                raise RuntimeError("S21 display control pipe unavailable")
            output = bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise RuntimeError("S21 display control deadline expired")
                    chunk = os.read(process.stdout.fileno(), limit + 1 - len(output))
                    if not chunk:
                        selector.unregister(process.stdout)
                        break
                    output.extend(chunk)
                    if len(output) > limit:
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
                            raise RuntimeError("S21 display control deadline expired")
                    finally:
                        os.close(child)
            status = process.poll()
            if time.monotonic() >= deadline:
                raise RuntimeError("S21 display control deadline expired")
            if status != 0:
                if status is not None and refusals and status in refusals:
                    raise RuntimeError(refusals[status])
                raise RuntimeError("S21 display control was refused")
            if not output.startswith(prefix):
                raise RuntimeError("S21 DRM scanout request differs")
            return output[len(prefix) :].decode("ascii").strip()
        finally:
            # Popen.__exit__ can wait indefinitely after a failed request.
            # Kill a live observer before closing the input on an aborted step.
            if process.poll() is None:
                process.kill()
            if process.stdin is not None:
                process.stdin.close()
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                # Failure cleanup only. A killed child can never yield evidence.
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

    _readers: tuple[_IdentityReader, ...] = ()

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
        self._credential_worker = ThreadPoolExecutor(max_workers=1)
        self.process = os.pidfd_open(qemu_pid, 0)
        try:
            deadline = time.monotonic() + BUDGET
            for _ in range(2):
                self._readers += (_IdentityReader(self.path, self.socket_identity),)
            owner = self._bus("GetNameOwner", deadline=deadline)
            if not isinstance(owner, str):
                raise RuntimeError("S21 display owner is unsupported")
            self.owner = owner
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
        self._credential_worker.shutdown()
        with ExitStack() as cleanup:
            for reader in self._readers:
                cleanup.callback(reader.close)
            self._readers = ()
            if self.process >= 0:
                os.close(self.process)
                self.process = -1

    def __enter__(self) -> DisplayConsole:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _require_socket(self) -> None:
        validate_socket(self.path)
        item = self.path.lstat()
        if (item.st_dev, item.st_ino) != self.socket_identity:
            raise RuntimeError("S21 display bus socket was replaced")

    def _call(self, arguments: list[str], deadline: float) -> str:
        self._require_socket()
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

    def _bus(self, method: str, *, deadline: float) -> str | int:
        _identity_target(method, self.owner)
        self._require_socket()
        reader = self._readers[int(method == "GetConnectionUnixProcessID")]
        value = reader.query(method, self.owner, deadline)
        if method != "GetNameOwner":
            return _unsigned("u " + value)
        if re.fullmatch(UNIQUE_NAME, value):
            return value
        raise RuntimeError("S21 display bus identity reply is malformed")

    def _property(self, path: str, interface: str, name: str, deadline: float) -> str:
        return self._call(["get-property", self.owner, path, interface, name], deadline)

    def _live(self, deadline: float) -> None:
        event = select.poll()
        if self.process < 0 or self.poisoned:
            raise RuntimeError("S21 display control is closed")
        event.register(self.process, select.POLLIN)
        if event.poll(0) or _process_identity(self.pid) != self.identity:
            raise RuntimeError("S21 display QEMU lifetime changed")
        if self._bus("GetNameOwner", deadline=deadline) != self.owner:
            raise RuntimeError("S21 display bus owner changed")
        # Both fresh bus connections must finish within this check even when
        # one credential query fails. Neither reader retains a connection.
        pid = self._credential_worker.submit(
            self._bus, "GetConnectionUnixProcessID", deadline=deadline
        )
        try:
            uid = self._bus("GetConnectionUnixUser", deadline=deadline)
        finally:
            owner_pid = pid.result()
        if owner_pid != self.pid or uid != os.getuid():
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
    if len(sys.argv) == 5 and sys.argv[1] == "--identity-reader":
        _serve_identities(Path(sys.argv[2]), (int(sys.argv[3]), int(sys.argv[4])))
        raise SystemExit(0)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check-socket",))
    parser.add_argument("socket", type=Path)
    args = parser.parse_args()
    try:
        validate_socket(args.socket)
    except (OSError, RuntimeError):
        raise SystemExit("S21 display bus qualification guard refused") from None
