#!/usr/bin/env python3
"""Replace a fixed display service in the disposable S21 guest."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
import errno
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time


FIXTURE = Path("/opt/linura-source/qualification/v010/session-security")
PROTECTION = (
    "linura-display-protection.service",
    "/usr/lib/linura/linura-executor-session",
)
COMPOSITOR = ("linura-s17-session.service", "/usr/bin/Hyprland")
CONTROL = ("linura-authorityd.service", "/usr/lib/linura/linura-authorityd")
OWNER_IMAGE = "/usr/lib/linura/linura-security-owner"
REPLACEMENT_AUTHORITY = Path("/opt/linura-s21-authority/replacement-authorityd")
REQUEST_DIRECTORY = Path("/var/lib/linura-authority")
REQUEST_JOURNAL = "approved-requests.sqlite3"
MAX_JOURNAL = 8 * 1024 * 1024
CORRUPT_HEADER = b"LNS21-BAD-SQLITE"
ARCHIVE_DIRECTORY = Path("/var/lib/linura/display-archives")
ARCHIVE_VOLUME = Path("/run/linura-s21-archive-volume")
ARCHIVE_CAPACITY = 8 * 1024 * 1024
ARCHIVE_FAULTS = (["archive-store"], ["archive-full"], ["archive-clear"])
NATIVE_WRITE_ARM = Path("/run/linura-s21-native-write-fault")
NATIVE_WRITE_PHASES = ("apply", "restore", "original-restore")
NATIVE_WRITE_ACTIONS = ("native-write-arm", "native-write-stopped", "native-write-kill")


def unit_identity(unit: str, image: str) -> dict:
    raw = subprocess.check_output(
        [
            "/usr/bin/systemctl",
            "show",
            "--property=ActiveState,InvocationID,MainPID",
            unit,
        ],
        stdin=subprocess.DEVNULL,
        timeout=3,
    )
    if len(raw) > 256:
        raise RuntimeError("S21 protection supervisor identity exceeds its bound")
    rows = [row.split("=", 1) for row in raw.decode("ascii").splitlines()]
    fields = dict(rows)
    if (
        len(rows) != 3
        or set(fields) != {"ActiveState", "InvocationID", "MainPID"}
        or fields["ActiveState"] != "active"
        or re.fullmatch(r"[0-9a-f]{32}", fields["InvocationID"]) is None
        or int(fields["InvocationID"], 16) == 0
        or re.fullmatch(r"[1-9][0-9]{0,9}", fields["MainPID"]) is None
    ):
        raise RuntimeError("S21 protection supervisor is unavailable")
    pid = int(fields["MainPID"])
    expected = Path(image).stat()
    actual = Path(f"/proc/{pid}/exe").stat()
    if (expected.st_dev, expected.st_ino) != (actual.st_dev, actual.st_ino):
        raise RuntimeError("S21 protection supervisor executes another image")
    return {"invocation": fields["InvocationID"], "pid": pid}


def logind_call(deadline: float, *arguments: str) -> subprocess.CompletedProcess:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("S21 compositor login observation expired")
    return subprocess.run(
        [
            "/usr/bin/busctl",
            "--system",
            "--auto-start=no",
            "--timeout=2s",
            "--json=short",
            *arguments,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=min(2, remaining),
    )


def graphical_session_path(pid: int, deadline: float) -> str | None:
    result = logind_call(
        deadline,
        "call",
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
        "GetSessionByPID",
        "u",
        str(pid),
    )
    if (
        result.returncode == 1
        and not result.stdout
        and result.stderr
        == (
            f"Call failed: PID {pid} does not belong to any known session\n".encode(
                "ascii"
            )
        )
    ):
        return None
    if result.returncode != 0 or len(result.stdout) > 1024:
        raise RuntimeError("S21 compositor PID lookup was refused by logind")
    message = json.loads(result.stdout)
    if (
        not isinstance(message, dict)
        or set(message) != {"type", "data"}
        or message["type"] != "o"
        or not isinstance(message["data"], list)
        or len(message["data"]) != 1
        or not isinstance(message["data"][0], str)
        or re.fullmatch(
            r"/org/freedesktop/login1/session/[A-Za-z0-9_]{1,192}", message["data"][0]
        )
        is None
    ):
        raise RuntimeError("S21 compositor PID lookup is not one logind session")
    return message["data"][0]


def observe_graphical_login(pid: int, seat: str, deadline: float) -> dict | None:
    path = graphical_session_path(pid, deadline)
    if path is None:
        return None
    stage("login-pid-resolved")
    result = logind_call(
        deadline,
        "get-property",
        "org.freedesktop.login1",
        path,
        "org.freedesktop.login1.Session",
        "Id",
    )
    if result.returncode != 0 or len(result.stdout) > 1024:
        raise RuntimeError("S21 compositor logind session has no stable identifier")
    identity = json.loads(result.stdout)
    if (
        not isinstance(identity, dict)
        or set(identity) != {"type", "data"}
        or identity["type"] != "s"
        or not isinstance(identity["data"], str)
        or re.fullmatch(r"[a-zA-Z0-9]{1,64}", identity["data"]) is None
    ):
        raise RuntimeError("S21 compositor logind session identifier is malformed")
    session = identity["data"]
    stage("login-id-read")
    fields = (
        "Id",
        "User",
        "Leader",
        "Seat",
        "Service",
        "Active",
        "Remote",
        "Type",
        "TimestampMonotonic",
    )
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("S21 compositor login observation expired")
    wire = subprocess.check_output(
        [
            "/usr/bin/loginctl",
            "show-session",
            session,
            "--no-pager",
            "--all",
            *(f"--property={field}" for field in fields),
        ],
        stdin=subprocess.DEVNULL,
        timeout=min(2, remaining),
    )
    if len(wire) > 4096:
        raise RuntimeError("S21 compositor login evidence exceeds its bound")
    pairs = [line.split("=", 1) for line in wire.decode("ascii").splitlines()]
    values = dict(pairs)
    if len(pairs) != len(fields) or set(values) != set(fields):
        raise RuntimeError("S21 compositor login evidence is incomplete")
    stage("login-details-read")
    if (
        values["Id"] != session
        or values["Leader"] != str(pid)
        or values["Service"] != "linura-s17-qualification"
        or values["Remote"] != "no"
        or values["Type"] != "wayland"
        or values["Seat"] != seat
        or values["Active"] not in ("yes", "no")
        or re.fullmatch(r"[1-9][0-9]{0,9}", values["User"]) is None
        or re.fullmatch(r"[1-9][0-9]{0,19}", values["TimestampMonotonic"]) is None
    ):
        raise RuntimeError("S21 substituted or unsupported compositor login")
    if values["Active"] == "no":
        return None
    if graphical_session_path(pid, deadline) != path:
        raise RuntimeError("S21 compositor changed logind session during observation")
    stage("login-pid-reconfirmed")
    return {
        "id": session,
        "uid": int(values["User"]),
        "pid": pid,
        "seat": values["Seat"],
        "monotonic_usec": int(values["TimestampMonotonic"]),
    }


@contextmanager
def login_notifications(category: bytes = b"session"):
    systemd = ctypes.CDLL("/usr/lib/libsystemd.so.0")
    handle = ctypes.c_void_p()
    systemd.sd_login_monitor_new.argtypes = [
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    for name in ("get_fd", "get_events", "flush", "unref"):
        getattr(systemd, "sd_login_monitor_" + name).argtypes = [ctypes.c_void_p]
    systemd.sd_login_monitor_unref.restype = ctypes.c_void_p
    if systemd.sd_login_monitor_new(category, ctypes.byref(handle)) < 0:
        raise RuntimeError("S21 logind session monitor is unavailable")
    try:
        fd = systemd.sd_login_monitor_get_fd(handle)
        events = systemd.sd_login_monitor_get_events(handle)
        if fd < 0 or events != select.POLLIN:
            raise RuntimeError("S21 logind session monitor has unsupported readiness")
        watcher = select.poll()
        watcher.register(fd, events)
        yield watcher, lambda: systemd.sd_login_monitor_flush(handle)
    finally:
        systemd.sd_login_monitor_unref(handle)


def require_replacement_seat(deadline: float) -> None:
    # udev completing a change does not mean logind has published the new
    # graphical seat yet. PAM needs that seat before opening the session.
    systemd = ctypes.CDLL("/usr/lib/libsystemd.so.0")
    systemd.sd_seat_can_graphical.argtypes = [ctypes.c_char_p]
    with login_notifications(b"seat") as (watcher, flush):
        while time.monotonic() < deadline:
            if flush() < 0:
                raise RuntimeError("S21 logind seat monitor failed")
            state = systemd.sd_seat_can_graphical(b"seat-s21")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if state == 1:
                return
            if state not in (0, -errno.ENXIO):
                raise RuntimeError("S21 logind graphical seat lookup failed")
            events = watcher.poll(int(remaining * 1000))
            if not events or any(flags != select.POLLIN for _, flags in events):
                break
    raise RuntimeError("S21 replacement seat is unavailable")


def graphical_login(pid: int, seat: str = "seat0", *, pidfd: int | None = None) -> dict:
    deadline = time.monotonic() + 10
    # Subscribe before the first snapshot. Drain notifications before sampling
    # so a change during the read remains queued for the next observation.
    with login_notifications() as (watcher, flush):
        stage("login-monitor-ready")
        if pidfd is not None:
            watcher.register(pidfd, select.POLLIN)
        while time.monotonic() < deadline:
            if flush() < 0:
                raise RuntimeError("S21 logind session monitoring was interrupted")
            observed = observe_graphical_login(pid, seat, deadline)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if observed is not None:
                return observed
            readable = watcher.poll(1 + int(remaining * 1000))
            if any(fd == pidfd for fd, _ in readable):
                stage("seat-leader-exited")
                raise RuntimeError("S21 seat leader exited before login")
            if not readable:
                break
            if any(events != select.POLLIN for _, events in readable):
                raise RuntimeError("S21 logind session monitoring lost readiness")
    raise RuntimeError("S21 replacement lacks its active local Wayland login")


def archive_capacity(action: str) -> dict:
    for path in (*ARCHIVE_DIRECTORY.parents, ARCHIVE_VOLUME.parent):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("S21 archive fault has a substituted parent")
    directory = ARCHIVE_DIRECTORY.lstat()
    if (
        not stat.S_ISDIR(directory.st_mode)
        or directory.st_uid != 0
        or stat.S_IMODE(directory.st_mode) != 0o700
        or list(ARCHIVE_DIRECTORY.iterdir())
    ):
        raise RuntimeError("S21 archive fault requires the fresh private Root archive")
    if action == "archive-store":
        ARCHIVE_VOLUME.mkdir(mode=0o700)
        subprocess.run(
            [
                "/usr/bin/mount",
                "-t",
                "tmpfs",
                "-o",
                "size=8m,nr_inodes=80,mode=0700,uid=0,gid=0,nodev,nosuid,noexec",
                "linura-s21-archive",
                str(ARCHIVE_VOLUME),
            ],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
        store = ARCHIVE_VOLUME / "store"
        store.mkdir(mode=0o700)
        subprocess.run(
            ["/usr/bin/mount", "--bind", str(store), str(ARCHIVE_DIRECTORY)],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
    expected = os.stat(ARCHIVE_VOLUME / "store", follow_symlinks=False)
    observed = ARCHIVE_DIRECTORY.stat()
    if (expected.st_dev, expected.st_ino) != (observed.st_dev, observed.st_ino):
        raise RuntimeError(
            "S21 archive fault mount does not bind the exact Root directory"
        )
    metrics = os.statvfs(ARCHIVE_DIRECTORY)
    limit = metrics.f_blocks * metrics.f_frsize
    if limit != ARCHIVE_CAPACITY:
        raise RuntimeError(
            "S21 archive fault does not have the requested finite capacity"
        )
    protection = None
    capacity_file = ARCHIVE_VOLUME / "capacity"
    if action != "archive-store":
        protection = unit_identity(*PROTECTION)
        process_view = (
            Path(f"/proc/{protection['pid']}/root")
            .joinpath(*ARCHIVE_DIRECTORY.parts[1:])
            .stat()
        )
        if (process_view.st_dev, process_view.st_ino) != (
            observed.st_dev,
            observed.st_ino,
        ):
            raise RuntimeError(
                "S21 archive capacity was not observed by the live Root service"
            )
    if action == "archive-full":
        if metrics.f_bavail * metrics.f_frsize != limit:
            raise RuntimeError("S21 archive fault volume has another consumer")
        fd = os.open(
            capacity_file, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600
        )
        try:
            os.posix_fallocate(fd, 0, limit)
            os.fsync(fd)
        finally:
            os.close(fd)
    elif action == "archive-clear":
        reserved = capacity_file.lstat()
        if (
            not stat.S_ISREG(reserved.st_mode)
            or reserved.st_uid != 0
            or reserved.st_nlink != 1
            or reserved.st_size != limit
            or reserved.st_dev != observed.st_dev
        ):
            raise RuntimeError("S21 archive fault capacity reserve changed identity")
        capacity_file.unlink()
    available = os.statvfs(ARCHIVE_DIRECTORY).f_bavail * metrics.f_frsize
    if (
        available != (0 if action == "archive-full" else limit)
        or protection is not None
        and unit_identity(*PROTECTION) != protection
    ):
        raise RuntimeError("S21 archive capacity postconditions changed")
    return {
        "device": observed.st_dev,
        "inode": observed.st_ino,
        "limit": limit,
        "available": available,
        "protection": protection,
    }


@contextmanager
def process_exit(pid: int):
    pidfd = os.pidfd_open(pid)
    try:
        ready = select.poll()
        ready.register(pidfd, select.POLLIN)
        yield pidfd, ready
    finally:
        os.close(pidfd)


def kill_service(unit: str, image: str, original: dict) -> None:
    with process_exit(original["pid"]) as (pidfd, ready):
        if unit_identity(unit, image) != original or ready.poll(0):
            raise RuntimeError("S21 service replacement lost the original lifetime")
        # A concurrent restart may change the unit's MainPID. Signal the
        # validated process lifetime through the same descriptor we poll.
        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        if not any(events & select.POLLIN for _, events in ready.poll(5_000)):
            raise RuntimeError("S21 service replacement could not prove exit")


def armed_write_marker(phase: str, boot: str, pid: int) -> bytes:
    return f"LNS21W:1\n{boot}\n{pid}\n{phase}\n".encode("ascii")


def require_stopped_writer(pid: int) -> None:
    with Path(f"/proc/{pid}/status").open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384 or [
        line for line in raw.splitlines() if line.startswith(b"State:")
    ] != [b"State:\tT (stopped)"]:
        raise RuntimeError("S21 native writer was not stopped inside the write")


def wait_for_native_write_stop(phase: str, scope: dict, deadline: float) -> None:
    # The protected writer publishes this closed marker immediately before it
    # stops. The guest observes only this immutable systemd invocation and PID.
    with process_exit(scope["pid"]) as (pidfd, exited):
        stage("write-marker")
        wait_for_native_write_marker(phase, scope, pidfd, deadline)
        # Journal delivery can precede the same native thread entering SIGSTOP.
        # A pidfd signals exit, not stop. Keep it open across the kernel
        # state check so that a replacement cannot satisfy the observation.
        stage("write-kernel-stop")
        while time.monotonic() < deadline:
            if exited.poll(0):
                raise RuntimeError("S21 native writer exited before stop")
            try:
                require_stopped_writer(scope["pid"])
            except RuntimeError:
                remaining = int((deadline - time.monotonic()) * 1000)
                if remaining <= 0:
                    break
                if exited.poll(min(5, remaining)):
                    raise RuntimeError("S21 native writer exited before stop") from None
                continue
            if exited.poll(0) or time.monotonic() >= deadline:
                break
            return
        raise RuntimeError("S21 native writer stop is unavailable")


def native_write_journal_matches(phase: str, scope: dict, deadline: float) -> list[str]:
    # PAM can move the same service MainPID into a logind session scope.
    # Resolve that scope from the live leader under the caller's pidfd.
    login = observe_graphical_login(scope["pid"], "seat0", deadline)
    if login is None or login["uid"] != pwd.getpwnam("linura").pw_uid:
        raise RuntimeError("S21 native writer lacks its graphical login")
    session = f"session-{login['id']}.scope"
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("S21 native write marker observation expired")
    invocation = subprocess.check_output(
        ["/usr/bin/systemctl", "show", "--property=InvocationID", "--value", session],
        stdin=subprocess.DEVNULL,
        timeout=min(remaining, 2),
    )
    if not re.fullmatch(rb"[0-9a-f]{32}\n", invocation) or not int(invocation, 16):
        raise RuntimeError("S21 graphical login scope has no invocation")
    common = [
        f"_PID={scope['pid']}",
        f"_UID={login['uid']}",
        f"_EXE={COMPOSITOR[1]}",
        "MESSAGE=linura-s21-write-fault: " + phase,
    ]
    return [
        *common,
        f"_SYSTEMD_INVOCATION_ID={scope['invocation']}",
        "+",
        *common,
        f"_SYSTEMD_SESSION={login['id']}",
        f"_SYSTEMD_UNIT={session}",
        "_SYSTEMD_INVOCATION_ID=" + invocation.decode("ascii").strip(),
    ]


def wait_for_native_write_marker(
    phase: str, scope: dict, pidfd: int, deadline: float
) -> None:
    matches = native_write_journal_matches(phase, scope, deadline)
    stage("write-journal-bound")
    try:
        wait_for_journal_marker(
            matches,
            f"linura-s21-write-fault: {phase}\n".encode("ascii"),
            pidfd,
            deadline,
        )
    except TimeoutError as error:
        # A stopped process alone cannot admit an interruption.
        try:
            require_stopped_writer(scope["pid"])
        except (OSError, RuntimeError):
            stage("write-stop-absent")
        else:
            stage("write-marker-absent")
        raise RuntimeError(
            "S21 native write did not publish its stop marker"
        ) from error


def wait_for_journal_marker(
    matches: list[str], expected: bytes, pidfd: int, deadline: float
) -> None:
    with subprocess.Popen(
        [
            "/usr/bin/journalctl",
            "--boot",
            "--follow",
            "--lines=1",
            "--no-pager",
            "--output=cat",
            *matches,
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as journal:
        assert journal.stdout is not None
        try:
            notifications = select.poll()
            notifications.register(journal.stdout, select.POLLIN)
            notifications.register(pidfd, select.POLLIN)
            observed = bytearray()
            while len(observed) < len(expected):
                remaining = deadline - time.monotonic()
                if remaining <= 0 or notifications.poll(int(remaining * 1000)) != [
                    (journal.stdout.fileno(), select.POLLIN)
                ]:
                    raise TimeoutError(
                        "S21 journal event unavailable during the original lifetime"
                    )
                chunk = os.read(journal.stdout.fileno(), len(expected) + 1)
                if not chunk:
                    raise RuntimeError("S21 journal closed before the required event")
                observed.extend(chunk)
                if not expected.startswith(observed):
                    raise RuntimeError("S21 journal marker differs")
        finally:
            journal.kill()
            journal.wait(timeout=2)


def wait_for_replacement_protection(
    uid: int, owner: dict, root: dict, since_us: int, deadline: float
) -> None:
    # Scheduling only. Control must independently authenticate the current
    # protection, layout and session before even presenting a new review.
    unit = f"linura-security-owner@{uid}.service"
    message = "linura-s21-display: owner-replacement-protected"
    with process_exit(owner["pid"]) as (pidfd, exited):
        if unit_identity(unit, OWNER_IMAGE) != owner or exited.poll(0):
            raise RuntimeError("S21 replacement lost the original security owner")
        wait_for_journal_marker(
            [
                f"--since=@{since_us // 1_000_000}.{since_us % 1_000_000:06d}",
                f"_SYSTEMD_UNIT={unit}",
                f"_SYSTEMD_INVOCATION_ID={owner['invocation']}",
                f"_PID={owner['pid']}",
                f"_UID={uid}",
                f"_EXE={OWNER_IMAGE}",
                f"MESSAGE={message}",
            ],
            (message + "\n").encode("ascii"),
            pidfd,
            deadline,
        )
        if (
            unit_identity(unit, OWNER_IMAGE) != owner
            or unit_identity(*PROTECTION) != root
            or exited.poll(0)
            or time.monotonic() >= deadline
        ):
            raise RuntimeError("S21 replacement protection lost its service binding")


def exercise_native_write_fault(provision, action: str, phase: str, boot: str) -> dict:
    unit, image = COMPOSITOR
    before = unit_identity(unit, image)
    expected = armed_write_marker(phase, boot, before["pid"])
    if action == "native-write-arm":
        candidate = provision.inspect_display_candidate(before["pid"], stage)
        if candidate.get("native_write_faults") is not True:
            raise RuntimeError(
                "S21 native writer fault requires its disposable build mode"
            )
        stage("original-login")
        login = graphical_login(before["pid"])
        fd = os.open(
            NATIVE_WRITE_ARM,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
            0o400,
        )
        with os.fdopen(fd, "wb") as marker:
            marker.write(expected)
            marker.flush()
            os.fchmod(marker.fileno(), 0o444)
        return {
            "before": before,
            "login": login,
            "candidate": candidate,
            "phase": phase,
        }
    stage("write-arm-readback")
    provision.require_root_file(NATIVE_WRITE_ARM)
    with NATIVE_WRITE_ARM.open("rb") as marker:
        if (
            marker.read(113) != expected
            or stat.S_IMODE(os.fstat(marker.fileno()).st_mode) != 0o444
        ):
            raise RuntimeError("S21 native write fault has another arm binding")
    if action == "native-write-stopped":
        wait_for_native_write_stop(phase, before, time.monotonic() + 40)
        stage("write-stopped-identity")
        if unit_identity(unit, image) != before:
            raise RuntimeError(
                "S21 native writer changed before its stopped observation"
            )
        return {"before": before, "phase": phase, "stopped": True}
    stage("write-kill")
    require_stopped_writer(before["pid"])
    NATIVE_WRITE_ARM.unlink()
    kill_service(unit, image, before)
    killed_boot_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    deadline = time.monotonic() + 2
    while True:
        exit_state = provision.command(
            "/usr/bin/systemctl",
            "show",
            "--property=MainPID,ExecMainCode,ExecMainStatus",
            unit,
        )
        if sorted(exit_state.splitlines()) == [
            "ExecMainCode=2",
            "ExecMainStatus=9",
            "MainPID=0",
        ]:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(
                "S21 supervised write interruption did not end in SIGKILL"
            )
        time.sleep(0.01)
    provision.command("/usr/bin/systemctl", "start", unit)
    after = unit_identity(unit, image)
    candidate = provision.inspect_display_candidate(after["pid"], stage)
    login = graphical_login(after["pid"])
    if (
        after["pid"] == before["pid"]
        or after["invocation"] == before["invocation"]
        or unit_identity(unit, image) != after
    ):
        raise RuntimeError("S21 interrupted writer did not enter a new invocation")
    return {
        "before": before,
        "after": after,
        "login": login,
        "candidate": candidate,
        "phase": phase,
        "exit_signal": 9,
        "killed_boot_ns": killed_boot_ns,
    }


def stop_seat_compositor(provision, before: dict) -> None:
    unit, image = COMPOSITOR
    with process_exit(before["pid"]) as (pidfd, exited):
        if unit_identity(unit, image) != before or exited.poll(0):
            raise RuntimeError("S21 seat replacement lost its original compositor")
        # Interrupt only the attested seat leader. A service-wide SIGTERM
        # first can tear down its PAM session while the compositor is still
        # handling shutdown. Still require the stop job, the same pidfd's
        # exit and inactive supervisor state without resetting any failure.
        stage("seat-stop")
        deadline = time.monotonic() + 15
        signal.pidfd_send_signal(pidfd, signal.SIGINT)
        provision.command("/usr/bin/systemctl", "stop", unit)
        stage("seat-stop-exit")
        remaining = deadline - time.monotonic()
        if (
            remaining <= 0
            or not any(
                events & select.POLLIN
                for _, events in exited.poll(int(remaining * 1000))
            )
            or time.monotonic() >= deadline
        ):
            raise RuntimeError("S21 seat replacement could not prove compositor exit")
        stage("seat-stop-readback")
        state = provision.command(
            "/usr/bin/systemctl", "show", "--property=MainPID,ActiveState", unit
        ).splitlines()
        if sorted(state) != ["ActiveState=inactive", "MainPID=0"]:
            if "ActiveState=failed" in state:
                stage("seat-stop-failed")
            raise RuntimeError("S21 seat replacement requires the compositor stopped")


def seat_keyboard() -> Path:
    # Q35's PS/2 keyboard is independent of the virtio PCI tree. Resolve its
    # event node by device number, never by a caller-provided event index.
    node = Path("/dev/input/by-path/platform-i8042-serio-0-event-kbd").stat()
    if not stat.S_ISCHR(node.st_mode) or os.major(node.st_rdev) != 13:
        raise RuntimeError("S21 seat keyboard is not an input device")
    event = Path(f"/sys/dev/char/13:{os.minor(node.st_rdev)}").resolve(strict=True)
    if not re.fullmatch(
        r"/sys/devices/platform/i8042/serio0/input/input[0-9]+/event[0-9]+",
        str(event),
    ) or (event.parents[2] / "driver").resolve(strict=True) != Path(
        "/sys/bus/serio/drivers/atkbd"
    ):
        raise RuntimeError("S21 seat keyboard lacks the original PS/2 binding")
    return event


def seat_udev(deadline: float, *args: str) -> list[str]:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise RuntimeError("S21 seat device observation expired")
    raw = subprocess.check_output(
        ["/usr/bin/udevadm", *args], stdin=subprocess.DEVNULL, timeout=remaining
    )
    if len(raw) > 16384 or time.monotonic() >= deadline:
        raise RuntimeError("S21 seat device observation exceeds its bound")
    return raw.decode("utf-8").splitlines()


def require_seat_devices(
    card: Path, keyboard: Path, seat: str, deadline: float
) -> None:
    if seat_keyboard() != keyboard:
        raise RuntimeError("S21 keyboard changed during the seat transfer")
    for path in (card, keyboard):
        rows = seat_udev(deadline, "info", "--query=property", "--path=" + str(path))
        seats = [row for row in rows if row.startswith("ID_SEAT=")]
        keys = [row for row in rows if row.startswith("ID_INPUT_KEYBOARD=")]
        if (seats != ["ID_SEAT=" + seat] and not (seat == "seat0" and not seats)) or (
            path == keyboard and keys != ["ID_INPUT_KEYBOARD=1"]
        ):
            raise RuntimeError("S21 device does not belong to the expected seat")


def publish_replacement_seat(card: Path, keyboard: Path) -> None:
    # loginctl writes rules and triggers events asynchronously. A drained
    # queue alone cannot prove those events ran with the new rules.
    deadline = time.monotonic() + 5
    seat_udev(deadline, "control", "--reload")
    seat_udev(deadline, "trigger", "--action=change", str(card), str(keyboard.parent))
    seat_udev(deadline, "settle", "--timeout=5")
    require_seat_devices(card, keyboard, "seat-s21", deadline)
    stage("seat-graphical")
    require_replacement_seat(deadline)


def replace_graphical_seat(provision) -> dict:
    # A secondary seat has its own graphical session and does not use a VT.
    module = FIXTURE / "s21_drm_connectors.py"
    provision.require_root_file(module)
    spec = importlib.util.spec_from_file_location("s21_seat_drm", module)
    if spec is None or spec.loader is None:
        raise RuntimeError("S21 seat replacement lacks the pinned DRM observer")
    drm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(drm)
    device, connectors = drm.connector_rows()
    card = (Path("/sys/dev/char") / device).resolve(strict=True)
    drm.require_virtio_gpu(card)
    systemctl = "/usr/bin/systemctl"
    loginctl = "/usr/bin/loginctl"
    unit, image = COMPOSITOR
    stage("original-identity")
    before = unit_identity(unit, image)
    protection = unit_identity(*PROTECTION)
    stage("original-compositor")
    candidate = provision.inspect_display_candidate(before["pid"], stage)
    stage("original-login")
    old_login = graphical_login(before["pid"])
    keyboard = seat_keyboard()
    require_seat_devices(card, keyboard, "seat0", time.monotonic() + 5)
    stage("old-exit")
    stop_seat_compositor(provision, before)
    stage("seat-attach")
    # logind attaches the seat-tagged input parent. libinput opens the event
    # child and the new protected owner requires its actual keyboard keymap.
    provision.command(loginctl, "attach", "seat-s21", str(card), str(keyboard.parent))

    stage("seat-configure")
    unit = provision.SEAT_SESSION
    provision.require_root_file(Path("/etc/systemd/system") / unit)
    stage("seat-settle")
    publish_replacement_seat(card, keyboard)
    stage("new-start")
    provision.command(systemctl, "start", unit)
    stage("new-identity")
    after = unit_identity(unit, image)
    stage("new-login")
    with process_exit(after["pid"]) as (pidfd, exited):
        if unit_identity(unit, image) != after or exited.poll(0):
            raise RuntimeError("S21 seat leader changed before login")
        new_login = graphical_login(after["pid"], "seat-s21", pidfd=pidfd)
        if exited.poll(0):
            raise RuntimeError("S21 seat leader changed during login")
    seat = provision.command(
        loginctl, "show-seat", "seat-s21", "--property=ActiveSession", "--value"
    )
    vt = provision.command(
        loginctl, "show-session", new_login["id"], "--property=VTNr", "--value"
    )
    require_seat_devices(card, keyboard, "seat-s21", time.monotonic() + 5)
    stage("new-compositor")
    if (
        seat != new_login["id"]
        or vt != "0"
        or drm.connector_rows() != (device, connectors)
        or provision.inspect_display_candidate(after["pid"], stage) != candidate
        or unit_identity(unit, image) != after
    ):
        raise RuntimeError(
            "S21 replacement does not own the original DRM on its new seat"
        )
    if unit_identity(*PROTECTION) != protection:
        raise RuntimeError("S21 seat handover replaced the original protection service")
    return {
        "before": before,
        "after": after,
        "login": {"before": old_login, "after": new_login},
        "device": device,
        "candidate": candidate,
    }


def replace_authority_build(provision, qualified_digest: str) -> dict:
    unit, image = CONTROL
    installed = Path(image)
    # The exact bundle stager owns this immutable guest directory. The
    # replacement never accepts a path or executable from the transport.
    provision.require_root_file(REPLACEMENT_AUTHORITY)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(REPLACEMENT_AUTHORITY, flags), "rb") as source:
        info = os.fstat(source.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o755
            or not 0 < info.st_size <= provision.S21_AUTHORITY_MAX_BYTES
        ):
            raise RuntimeError("S21 replacement authority executable is untrusted")
        before = unit_identity(unit, image)
        with installed.open("rb") as executable:
            if (
                hashlib.file_digest(executable, "sha256").hexdigest()
                != qualified_digest
            ):
                raise RuntimeError(
                    "S21 original authority differs from its qualified marker"
                )
        with tempfile.TemporaryDirectory(
            prefix=".s21-authority-build-", dir=installed.parent
        ) as work:
            staged = Path(work) / installed.name
            with staged.open("xb") as target:
                digest = hashlib.sha256()
                remaining = info.st_size
                while remaining:
                    chunk = source.read(min(remaining, 64 * 1024))
                    if not chunk:
                        raise RuntimeError("S21 replacement authority was truncated")
                    digest.update(chunk)
                    target.write(chunk)
                    remaining -= len(chunk)
                end = os.fstat(source.fileno())
                if (
                    source.read(1)
                    or end.st_size != info.st_size
                    or end.st_ctime_ns != info.st_ctime_ns
                ):
                    raise RuntimeError(
                        "S21 replacement authority changed during staging"
                    )
                replacement_digest = digest.hexdigest()
                os.fchmod(target.fileno(), 0o755)
                target.flush()
                os.fsync(target.fileno())
            if replacement_digest == qualified_digest:
                raise RuntimeError(
                    "S21 build replacement requires two different executables"
                )
            stage("old-exit")
            # Stop through systemd to suppress automatic restart whilst the
            # proven old process is being retired.
            with process_exit(before["pid"]) as (_, exited):
                if unit_identity(unit, image) != before or exited.poll(0):
                    raise RuntimeError(
                        "S21 authority build replacement lost the original lifetime"
                    )
                subprocess.run(
                    ["/usr/bin/systemctl", "stop", unit],
                    stdin=subprocess.DEVNULL,
                    check=True,
                    timeout=15,
                )
                if not any(events & select.POLLIN for _, events in exited.poll(0)):
                    raise RuntimeError("S21 original authority build still runs")
                state = provision.command(
                    "/usr/bin/systemctl",
                    "show",
                    "--property=ActiveState,MainPID",
                    unit,
                )
                if sorted(state.splitlines()) != ["ActiveState=inactive", "MainPID=0"]:
                    raise RuntimeError(
                        "S21 authority build replacement requires a stopped service"
                    )
                os.replace(staged, installed)
                directory_fd = os.open(installed.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        stage("new-start")
        subprocess.run(
            ["/usr/bin/systemctl", "start", unit],
            stdin=subprocess.DEVNULL,
            check=True,
            timeout=25,
        )
        after = unit_identity(unit, image)
        with installed.open("rb") as executable:
            if (
                hashlib.file_digest(executable, "sha256").hexdigest()
                != replacement_digest
                or before["invocation"] == after["invocation"]
                or before["pid"] == after["pid"]
            ):
                raise RuntimeError(
                    "S21 replacement authority replacement differs from its staged image"
                )
    return {
        "before": before | {"sha256": qualified_digest},
        "after": after | {"sha256": replacement_digest},
    }


def stage(name: str) -> None:
    # Call sites provide fixed stage names. The host retains only known labels,
    # never the remote traceback, file metadata or subprocess output.
    print(f"S21 replacement stage {name}", file=sys.stderr, flush=True)


def journal_snapshot(
    fd: int, owner: int, minimum: int
) -> tuple[os.stat_result, str, bytes]:
    meta = os.fstat(fd)
    if (
        not stat.S_ISREG(meta.st_mode)
        or meta.st_uid != owner
        or stat.S_IMODE(meta.st_mode) != 0o600
        or meta.st_nlink != 1
        or not minimum <= meta.st_size <= MAX_JOURNAL
    ):
        raise RuntimeError(
            "S21 fault fixture requires one bounded private request journal"
        )
    digest = hashlib.sha256()
    offset = 0
    prefix = os.pread(fd, len(CORRUPT_HEADER), 0)
    while offset < meta.st_size:
        block = os.pread(fd, min(65536, meta.st_size - offset), offset)
        if not block:
            raise RuntimeError("S21 fault fixture observed a truncated request journal")
        digest.update(block)
        offset += len(block)
    end = os.fstat(fd)
    if end.st_ctime_ns != meta.st_ctime_ns or end.st_size != meta.st_size:
        raise RuntimeError("S21 request journal changed during independent observation")
    return meta, digest.hexdigest(), prefix


def checkpoint_request_pages() -> None:
    # Only the unprivileged child opens SQLite. The parent has already proved
    # the stopped service, private directory and database descriptor.
    import sqlite3

    connection = sqlite3.connect(
        f"file:{REQUEST_JOURNAL}?mode=rw", uri=True, isolation_level=None, timeout=0.25
    )
    try:
        connection.execute("PRAGMA trusted_schema=OFF")
        if (
            connection.execute("PRAGMA application_id").fetchone() != (0x4C4E5251,)
            or connection.execute("PRAGMA journal_mode").fetchone() != ("wal",)
            or connection.execute("PRAGMA page_size").fetchone() != (4096,)
            or not 1
            <= connection.execute("PRAGMA page_count").fetchone()[0]
            <= MAX_JOURNAL // 4096
            or connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
            != (0, 0, 0)
        ):
            raise RuntimeError(
                "S21 fault requires a complete request journal checkpoint"
            )
    finally:
        connection.close()


def require_stopped_control() -> None:
    state = subprocess.check_output(
        ["/usr/bin/systemctl", "show", "--property=MainPID,ActiveState", CONTROL[0]],
        stdin=subprocess.DEVNULL,
        timeout=3,
    )
    if sorted(state.splitlines()) != [b"ActiveState=inactive", b"MainPID=0"]:
        raise RuntimeError("S21 fault requires inactive Control before injection")


def checkpoint_stopped_journal(
    directory: int, fd: int, account: pwd.struct_passwd
) -> None:
    # SIGTERM can leave the authenticated pages in the WAL. Damaging only
    # the main file then tests successful WAL recovery instead of corruption.
    # Never unlink WAL files or open service-owned SQLite content as root.
    owner = account.pw_uid
    before, _, header = journal_snapshot(fd, owner, 4096)
    if not owner or not account.pw_gid or header != b"SQLite format 3\0":
        raise RuntimeError("S21 checkpoint requires the private request database")
    suffixes = ("-wal", "-shm", "-journal")
    for suffix in suffixes:
        try:
            side = os.stat(
                REQUEST_JOURNAL + suffix, dir_fd=directory, follow_symlinks=False
            )
        except FileNotFoundError:
            continue
        if (
            suffix == "-journal"
            or not stat.S_ISREG(side.st_mode)
            or side.st_uid != owner
            or stat.S_IMODE(side.st_mode) != 0o600
            or side.st_nlink != 1
            or side.st_size > MAX_JOURNAL
        ):
            raise RuntimeError("S21 unsafe request journal sidecar")
    require_stopped_control()
    subprocess.run(
        [
            "/usr/bin/python3",
            "-I",
            "-S",
            str(FIXTURE / "replace-s21-protection.py"),
            "checkpoint",
        ],
        user=owner,
        group=account.pw_gid,
        extra_groups=(),
        umask=0o077,
        env={"PATH": "/usr/bin", "LC_ALL": "C"},
        stdin=subprocess.DEVNULL,
        cwd=f"/proc/self/fd/{directory}",
        check=True,
        timeout=3,
    )
    require_stopped_control()
    for suffix in suffixes:
        try:
            os.stat(REQUEST_JOURNAL + suffix, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise RuntimeError("S21 checkpoint retained a request journal sidecar")
    if not os.path.samestat(
        REQUEST_DIRECTORY.lstat(), os.fstat(directory)
    ) or not os.path.samestat(
        before, os.stat(REQUEST_JOURNAL, dir_fd=directory, follow_symlinks=False)
    ):
        raise RuntimeError("S21 checkpoint did not leave one stable request database")
    os.fsync(fd)
    os.fsync(directory)


def fault_request_journal(torn: bool) -> dict:
    unit, image = CONTROL
    stage("journal-identity")
    identity = unit_identity(unit, image)
    account = pwd.getpwnam("linura-authority")
    owner = account.pw_uid
    subprocess.run(
        ["/usr/bin/systemctl", "stop", unit],
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=15,
    )
    if Path(f"/proc/{identity['pid']}").exists():
        raise RuntimeError(
            "S21 request journal fault requires a stopped Control service"
        )
    stage("journal-directory")
    for path in REQUEST_DIRECTORY.parents:
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("S21 request journal fault has a substituted parent")
    directory = os.open(REQUEST_DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory_info = os.fstat(directory)
        if (
            directory_info.st_uid != owner
            or stat.S_IMODE(directory_info.st_mode) != 0o700
        ):
            raise RuntimeError(
                "S21 request journal directory is not the supervised store"
            )
        if os.listdir(directory).count(REQUEST_JOURNAL) != 1:
            raise RuntimeError("S21 request journal was never persisted")
        fd = os.open(
            REQUEST_JOURNAL,
            os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=directory,
        )
        try:
            stage("journal-checkpoint")
            checkpoint_stopped_journal(directory, fd, account)
            stage("journal-inject")
            initial, before, header = journal_snapshot(fd, owner, 4096)
            sqlite_header = b"SQLite format 3\0"
            if header != sqlite_header:
                raise RuntimeError("S21 fault fixture expected a real SQLite journal")
            expected_size = initial.st_size
            expected_header = CORRUPT_HEADER
            if torn:
                # Retain the real page prefix but discard the remainder of
                # even the first page. The cold service must handle a partial file.
                expected_size = 512
                expected_header = sqlite_header
                os.ftruncate(fd, expected_size)
            elif os.pwrite(fd, CORRUPT_HEADER, 0) != len(CORRUPT_HEADER):
                raise RuntimeError("S21 request journal fault did not reach storage")
            os.fsync(fd)
            faulted, rejected, header = journal_snapshot(fd, owner, expected_size)
            if (
                rejected == before
                or header != expected_header
                or faulted.st_size != expected_size
            ):
                raise RuntimeError("S21 request journal fault readback differs")
            stage("journal-cold-start")
            attempt = subprocess.run(
                ["/usr/bin/systemctl", "start", unit],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=25,
            )
            state = subprocess.check_output(
                [
                    "/usr/bin/systemctl",
                    "show",
                    "--property=MainPID,ActiveState,Result,ExecMainStatus,ExecMainPID",
                    unit,
                ],
                stdin=subprocess.DEVNULL,
                timeout=3,
            )
            fields = state.splitlines()
            failed = [
                line
                for line in fields
                if re.fullmatch(rb"ExecMainPID=[1-9][0-9]{0,9}", line)
            ]
            if (
                len(state) > 1024
                or attempt.returncode != 1
                or len(failed) != 1
                or len(fields) != 5
                or set(fields) - set(failed)
                != {
                    b"MainPID=0",
                    b"ActiveState=failed",
                    b"Result=exit-code",
                    b"ExecMainStatus=1",
                }
            ):
                raise RuntimeError(
                    "S21 Control did not refuse the corrupted durable journal"
                )
            failed_pid = failed[0].removeprefix(b"ExecMainPID=").decode("ascii")
            stage("journal-refusal")
            failure = subprocess.run(
                [
                    "/usr/bin/journalctl",
                    "--boot=0",
                    "--quiet",
                    "--no-pager",
                    "--output=cat",
                    "--lines=2",
                    "--unit=" + unit,
                    "--grep=^linura-authorityd failed closed: cannot open approved structured "
                    "request journal: durable transaction storage failure: "
                    "(file is not a database|database disk image is malformed)$",
                    "_PID=" + failed_pid,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=3,
            )
            if (
                failure.returncode != 0
                or not failure.stdout
                or len(failure.stdout) > 1024
            ):
                raise RuntimeError(
                    "S21 cold Control refusal lacks the exact SQLite failure"
                )
            stage("journal-readback")
            observed = os.stat(REQUEST_JOURNAL, dir_fd=directory, follow_symlinks=False)
            _, after, header = journal_snapshot(fd, owner, expected_size)
            if (
                (observed.st_dev, observed.st_ino, observed.st_size)
                != (initial.st_dev, initial.st_ino, expected_size)
                or rejected != after
                or header != expected_header
            ):
                raise RuntimeError("S21 Control rewrote the corrupted durable journal")
            return {
                "checkpoint": "wal-truncated-before-fault",
                "before": before,
                "faulted": rejected,
                "after": after,
                "initial_bytes": initial.st_size,
                "faulted_bytes": expected_size,
                "cold_start_exit": 1,
                "fault_class": "sqlite-cold-refusal",
            }
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def main() -> None:
    if sys.argv[1:] == ["checkpoint"]:
        account = pwd.getpwnam("linura-authority")
        if (
            not os.geteuid()
            or os.geteuid() != account.pw_uid
            or os.getegid() != account.pw_gid
            or os.getgroups()
            or Path(__file__) != FIXTURE / "replace-s21-protection.py"
            or Path.cwd() != REQUEST_DIRECTORY
        ):
            raise RuntimeError("S21 refused the request checkpoint identity")
        checkpoint_request_pages()
        return
    if (
        sys.argv[1:]
        not in (
            [],
            ["compositor"],
            ["owner"],
            ["control"],
            ["authority-build"],
            ["seat"],
            ["root-crash"],
            ["corrupt-journal"],
            ["torn-journal"],
            *ARCHIVE_FAULTS,
            *(
                [action, phase]
                for action in NATIVE_WRITE_ACTIONS
                for phase in NATIVE_WRITE_PHASES
            ),
        )
        or Path(__file__) != FIXTURE / "replace-s21-protection.py"
    ):
        raise RuntimeError("S21 protection replacement requires its fixed fixture")
    stage("guard")
    native_write_fault = len(sys.argv) == 3 and sys.argv[1] in NATIVE_WRITE_ACTIONS
    compositor = sys.argv[1:] == ["compositor"]
    owner = sys.argv[1:] == ["owner"]
    control = sys.argv[1:] == ["control"]
    authority_build = sys.argv[1:] == ["authority-build"]
    seat = sys.argv[1:] == ["seat"]
    root_crash = sys.argv[1:] == ["root-crash"]
    journal_fault = sys.argv[1:] in (["corrupt-journal"], ["torn-journal"])
    unit, image = (
        CONTROL
        if control or journal_fault or authority_build
        else COMPOSITOR
        if compositor or seat or native_write_fault
        else PROTECTION
    )
    if owner or not sys.argv[1:]:
        uid = pwd.getpwnam("linura").pw_uid
        if not 0 < uid < 2**32:
            raise RuntimeError(
                "S21 owner replacement requires the disposable graphical login"
            )
        if owner:
            unit, image = f"linura-security-owner@{uid}.service", OWNER_IMAGE
    guard = FIXTURE / "provision-native-session.py"
    for parent in guard.parents:
        metadata = parent.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError("S21 protection guard path is untrusted")
    metadata = guard.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_nlink != 1
        or metadata.st_mode & 0o022
    ):
        raise RuntimeError("S21 protection guard is untrusted")
    spec = importlib.util.spec_from_file_location("provision_native", guard)
    if spec is None or spec.loader is None:
        raise RuntimeError("S21 protection fixture guard is unavailable")
    provision = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(provision)
    provision.require_disposable_guest()
    provision.require_root_file(Path(__file__))
    provision.require_root_file(Path(image))
    provision.require_root_file(provision.S21_AUTHORITY_MARKER)
    provision.require_root_file(provision.SOURCE_SHA_FILE)
    source = provision.SOURCE_SHA_FILE.read_text(encoding="ascii").strip()
    boot = provision.BOOT_ID.read_text(encoding="ascii").strip()
    if (
        re.fullmatch(r"[0-9a-f]{40}", source) is None
        or re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) is None
    ):
        raise RuntimeError("S21 protection fixture lost exact source or boot identity")
    with provision.S21_AUTHORITY_MARKER.open("rb") as marker:
        binding = marker.read(513)
    if (
        re.fullmatch(
            rb"LNS21Q:1\nsource_sha="
            + source.encode("ascii")
            + rb"\nboot_id="
            + boot.encode("ascii")
            + rb"\nauthority_sha256=[0-9a-f]{64}\n",
            binding,
        )
        is None
    ):
        raise RuntimeError("S21 protection fixture has another source or boot binding")
    if native_write_fault:
        evidence = exercise_native_write_fault(
            provision, sys.argv[1], sys.argv[2], boot
        )
        if provision.BOOT_ID.read_text(encoding="ascii").strip() != boot:
            raise RuntimeError("S21 native write fault changed its guest boot")
        print(
            json.dumps(
                evidence
                | {
                    "source_sha": source,
                    "boot_id": boot,
                    "sampled_boot_ns": time.clock_gettime_ns(time.CLOCK_BOOTTIME),
                },
                sort_keys=True,
            )
        )
        return
    if journal_fault:
        evidence = fault_request_journal(sys.argv[1:] == ["torn-journal"])
        evidence.update(source_sha=source, boot_id=boot)
        print(json.dumps(evidence, sort_keys=True))
        return
    if authority_build:
        digest = binding.removesuffix(b"\n").rsplit(b"=", 1)[1].decode("ascii")
        report = replace_authority_build(provision, digest)
        print(
            json.dumps(report | {"source_sha": source, "boot_id": boot}, sort_keys=True)
        )
        return
    if seat:
        report = replace_graphical_seat(provision)
        if provision.BOOT_ID.read_text(encoding="ascii").strip() != boot:
            raise RuntimeError("S21 seat changed across a kernel restart")
        print(
            json.dumps(report | {"source_sha": source, "boot_id": boot}, sort_keys=True)
        )
        return
    if sys.argv[1:] in ARCHIVE_FAULTS:
        evidence = archive_capacity(sys.argv[1])
        evidence.update(source_sha=source, boot_id=boot)
        print(json.dumps(evidence, sort_keys=True))
        return
    stage("original-identity")
    pre = unit_identity(unit, image)
    report: dict[str, object] = {"source_sha": source, "boot_id": boot, "before": pre}
    if not sys.argv[1:]:
        retained_owner = unit_identity(
            f"linura-security-owner@{uid}.service", OWNER_IMAGE
        )
    if compositor:
        stage("original-compositor")
        provision.inspect_display_candidate(pre["pid"], stage)
        stage("original-login")
        original_login = graphical_login(pre["pid"])
    if compositor or owner or control or root_crash:
        stage("old-exit")
        kill_service(unit, image, pre)
        # A fresh service start is permitted after the exact old process died.
        action = "start"
    else:
        action = "restart"
    stage("new-start")
    deadline = time.monotonic() + 25
    since_us = time.time_ns() // 1000
    subprocess.run(
        ["/usr/bin/systemctl", action, unit],
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=25,
    )
    stage("new-identity")
    post = unit_identity(unit, image)
    if compositor:
        stage("new-compositor")
        provision.inspect_display_candidate(post["pid"], stage)
        stage("new-login")
        replacement_login = graphical_login(post["pid"])
        if unit_identity(unit, image) != post or (
            original_login["id"] == replacement_login["id"]
            or original_login["uid"] != replacement_login["uid"]
            or original_login["seat"] != replacement_login["seat"]
            or original_login["monotonic_usec"] >= replacement_login["monotonic_usec"]
        ):
            raise RuntimeError(
                "S21 replaced service did not enter a new same-seat login"
            )
        report["login"] = {"before": original_login, "after": replacement_login}
    stage("replacement-binding")
    if (
        pre["invocation"] == post["invocation"]
        or pre["pid"] == post["pid"]
        or Path(f"/proc/{pre['pid']}").exists()
        or provision.BOOT_ID.read_text(encoding="ascii").strip() != boot
    ):
        raise RuntimeError(
            "S21 protection fixture did not replace the exact old service"
        )
    report["after"] = post
    if not sys.argv[1:]:
        stage("replacement-protection")
        wait_for_replacement_protection(uid, retained_owner, post, since_us, deadline)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
