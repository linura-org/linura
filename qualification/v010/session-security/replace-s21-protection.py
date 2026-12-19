#!/usr/bin/env python3
"""Replace a fixed display service in the disposable S21 guest."""

from __future__ import annotations

from contextlib import contextmanager
import ctypes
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


def observe_graphical_login(pid: int, seat: str, deadline: float) -> dict | None:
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
    rows = (
        subprocess.check_output(
            ["/usr/bin/loginctl", "list-sessions", "--no-legend", "--no-pager"],
            stdin=subprocess.DEVNULL,
            timeout=min(2, remaining),
        )
        .decode("ascii")
        .splitlines()
    )
    if len(rows) > 16:
        raise RuntimeError("S21 compositor login inventory is ambiguous")
    observed = None
    for row in rows:
        columns = row.split()
        if not columns or re.fullmatch(r"[a-zA-Z0-9]{1,64}", columns[0]) is None:
            raise RuntimeError("S21 compositor login identity is malformed")
        session = columns[0]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeError("S21 compositor login observation expired")
        wire = subprocess.check_output(
            [
                "/usr/bin/loginctl",
                "show-session",
                session,
                "--no-pager",
                # Preserve the empty Seat property of unrelated SSH sessions.
                "--all",
                "--property=" + ",".join(fields),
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
        if values["Leader"] != str(pid) or values["Active"] != "yes":
            continue
        if (
            values["Id"] != session
            or values["Service"] != "linura-s17-qualification"
            or values["Remote"] != "no"
            or values["Type"] != "wayland"
            or values["Seat"] != seat
            or re.fullmatch(r"[1-9][0-9]{0,9}", values["User"]) is None
            or re.fullmatch(r"[1-9][0-9]{0,19}", values["TimestampMonotonic"]) is None
        ):
            raise RuntimeError("S21 substituted or unsupported compositor login")
        if observed is not None:
            raise RuntimeError("S21 compositor has multiple active local logins")
        observed = {
            "id": session,
            "uid": int(values["User"]),
            "pid": pid,
            "seat": values["Seat"],
            "monotonic_usec": int(values["TimestampMonotonic"]),
        }
    return observed


@contextmanager
def login_notifications():
    systemd = ctypes.CDLL("/usr/lib/libsystemd.so.0")
    handle = ctypes.c_void_p()
    systemd.sd_login_monitor_new.argtypes = [
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    for name in ("get_fd", "get_events", "flush", "unref"):
        getattr(systemd, "sd_login_monitor_" + name).argtypes = [ctypes.c_void_p]
    systemd.sd_login_monitor_unref.restype = ctypes.c_void_p
    if systemd.sd_login_monitor_new(b"session", ctypes.byref(handle)) < 0:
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


def graphical_login(pid: int, seat: str = "seat0") -> dict:
    deadline = time.monotonic() + 10
    # Subscribe before the first snapshot. Drain notifications before sampling
    # so a change during the read remains queued for the next observation.
    with login_notifications() as (watcher, flush):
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


def replace_graphical_seat(provision) -> dict:
    # Move only the guest's independently identified virtio DRM card. A
    # secondary seat has its own graphical session and does not use a VT.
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
    stage("original-compositor")
    candidate = provision.inspect_display_candidate(before["pid"], stage)
    stage("original-login")
    old_login = graphical_login(before["pid"])
    stage("old-exit")
    with process_exit(before["pid"]) as (_, exited):
        if unit_identity(unit, image) != before or exited.poll(0):
            raise RuntimeError("S21 seat replacement lost its original compositor")
        provision.command(systemctl, "stop", unit)
        if not any(events & select.POLLIN for _, events in exited.poll(0)):
            raise RuntimeError("S21 seat replacement could not prove compositor exit")
        if sorted(
            provision.command(
                systemctl, "show", "--property=MainPID,ActiveState", unit
            ).splitlines()
        ) != ["ActiveState=inactive", "MainPID=0"]:
            raise RuntimeError("S21 seat replacement requires the compositor stopped")
    provision.command(loginctl, "attach", "seat-s21", str(card))

    conf = Path("/run/systemd/system") / (unit + ".d")
    conf.mkdir(mode=0o755)
    with (conf / "seat-s21.conf").open("x", encoding="ascii") as drop_in:
        drop_in.write(
            "[Service]\n"
            "TTYPath=\n"
            "StandardInput=null\n"
            "TTYReset=no\n"
            "TTYVHangup=no\n"
            "UnsetEnvironment=AQ_NO_KMS_REQUIREMENT\n"
            "Environment=XDG_SEAT=seat-s21 XDG_VTNR=0\n"
        )
    provision.command(systemctl, "daemon-reload")
    provision.command("/usr/bin/udevadm", "settle", "--timeout=5")
    stage("new-start")
    provision.command(systemctl, "start", unit)
    stage("new-identity")
    after = unit_identity(unit, image)
    stage("new-login")
    new_login = graphical_login(after["pid"], "seat-s21")
    seat = provision.command(
        loginctl, "show-seat", "seat-s21", "--property=ActiveSession", "--value"
    )
    vt = provision.command(
        loginctl, "show-session", new_login["id"], "--property=VTNr", "--value"
    )
    properties = provision.command(
        "/usr/bin/udevadm", "info", "--query=property", "--path=" + str(card)
    ).splitlines()
    stage("new-compositor")
    if (
        seat != new_login["id"]
        or vt != "0"
        or [row for row in properties if row.startswith("ID_SEAT=")]
        != ["ID_SEAT=seat-s21"]
        or drm.connector_rows() != (device, connectors)
        or provision.inspect_display_candidate(after["pid"], stage) != candidate
        or unit_identity(unit, image) != after
    ):
        raise RuntimeError(
            "S21 replacement does not own the original DRM on its new seat"
        )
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
        )
        or Path(__file__) != FIXTURE / "replace-s21-protection.py"
    ):
        raise RuntimeError("S21 protection replacement requires its fixed fixture")
    stage("guard")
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
        if compositor or seat
        else PROTECTION
    )
    if owner:
        uid = pwd.getpwnam("linura").pw_uid
        if not 0 < uid < 2**32:
            raise RuntimeError(
                "S21 owner replacement requires the disposable graphical login"
            )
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
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
