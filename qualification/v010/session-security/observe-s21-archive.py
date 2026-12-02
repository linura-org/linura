#!/usr/bin/env python3
"""Independently read the bounded Root archive in an exact-source S21 guest."""

from contextlib import ExitStack, contextmanager
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time


FIXTURE = Path("/opt/linura-source/qualification/v010/session-security")
STORE = Path("/var/lib/linura")
DIGEST = r"[0-9a-f]{64}"
CHECKPOINT = re.compile(r"[a-z-]{1,48}" + DIGEST + r"\.checkpoint")
PAYLOAD_LIMIT = 384 * 1024
ARCHIVE_LIMIT = 329 + 16 * (6 + 255 + PAYLOAD_LIMIT)


@contextmanager
def locked_store(name: str):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with ExitStack() as stack:
        descriptor = os.open("/", flags)
        stack.callback(os.close, descriptor)
        for component in (*STORE.parts[1:], name):
            descriptor = os.open(component, flags, dir_fd=descriptor)
            stack.callback(os.close, descriptor)
            info = os.fstat(descriptor)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RuntimeError("S21 archive store path is untrusted")
        if stat.S_IMODE(os.fstat(descriptor).st_mode) != 0o700:
            raise RuntimeError("S21 archive store is not private")
        fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        yield descriptor


def stored_bytes(directory: int, name: str, limit: int) -> bytes:
    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
        dir_fd=directory,
    )
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_uid != 0
            or before.st_nlink != 1
            or not 1 <= before.st_size <= limit
        ):
            raise RuntimeError("S21 archive member is not a bounded private Root file")
        raw = stream.read(limit + 1)
        after = os.fstat(fd)
    if len(raw) != before.st_size or before.st_ctime_ns != after.st_ctime_ns:
        raise RuntimeError("S21 archive member changed during observation")
    return raw


def inventory_digest(members: dict[str, str]) -> str:
    digest = hashlib.sha256(b"linura.display.root-kept-reference-inventory.v1\0")
    for name, payload in sorted(members.items()):
        raw = name.encode("ascii")
        digest.update(struct.pack(">Q", len(raw)))
        digest.update(raw)
        digest.update(bytes.fromhex(payload))
    return digest.hexdigest()


def archive_members(raw: bytes) -> tuple[tuple[str, ...], dict[str, str]]:
    if not raw.startswith(b"LNDA:2\n") or not 329 <= len(raw) <= ARCHIVE_LIMIT:
        raise RuntimeError("S21 Root archive header is unsupported")
    scope = tuple(
        raw[7 + 64 * index : 71 + 64 * index].decode("ascii") for index in range(5)
    )
    count = int.from_bytes(raw[327:329], "big")
    if not 1 <= count <= 16 or any(
        re.fullmatch(DIGEST, value) is None or int(value, 16) == 0 for value in scope
    ):
        raise RuntimeError("S21 Root archive contains unrecognized ownership")
    offset = 329
    members = {}
    previous = ""
    for _ in range(count):
        size, length = struct.unpack_from(">HI", raw, offset)
        offset += 6
        name = raw[offset : offset + size].decode("ascii")
        offset += size
        if (
            offset + length > len(raw)
            or not 1 <= length <= PAYLOAD_LIMIT
            or name <= previous
            or CHECKPOINT.fullmatch(name) is None
            or not name.startswith(("attempt-", "ordinary-"))
        ):
            raise RuntimeError("S21 Root archive contains an invalid checkpoint")
        members[name] = hashlib.sha256(raw[offset : offset + length]).hexdigest()
        offset += length
        previous = name
    if offset != len(raw) or [
        name for name in members if name.startswith("attempt-")
    ] != [f"attempt-{scope[1]}.checkpoint"]:
        raise RuntimeError("S21 Root archive lacks exact predecessor ancestry")
    return scope, members


def active_members(active: int) -> dict[str, str]:
    members = {}
    with os.scandir(active) as entries:
        for index, entry in enumerate(entries):
            name = entry.name
            if index >= 256 or CHECKPOINT.fullmatch(name) is None:
                raise RuntimeError(
                    "S21 active recovery checkpoint inventory is invalid"
                )
            raw = stored_bytes(active, name, 47 + PAYLOAD_LIMIT)
            payload = raw[47:]
            digest = hashlib.sha256(payload)
            if (
                not raw.startswith(b"LNRJ:1\n")
                or not payload
                or int.from_bytes(raw[39:47], "big") != len(payload)
                or raw[7:39] != digest.digest()
            ):
                raise RuntimeError("S21 active recovery checkpoint digest differs")
            members[name] = digest.hexdigest()
    if not members:
        raise RuntimeError("S21 Root recovery has no durable active records")
    return members


def protected_history(phase: str) -> dict:
    with locked_store("display-recovery") as active:
        members = active_members(active)
        attempts = [
            name.removeprefix("attempt-")
            for name in members
            if name.startswith("attempt-")
        ]
        if len(attempts) != 1:
            raise RuntimeError("S21 Root recovery lacks the exact original attempt")
        if phase == "ordinary-current-history":
            prepared = members.get("ordinary-current-prepared-" + attempts[0])
            spent = members.get("ordinary-current-spent-" + attempts[0])
            if (
                prepared is None
                or spent != prepared
                or any(name.startswith("ordinary-final-") for name in members)
            ):
                raise RuntimeError(
                    "S21 Root has no exact spent current-commit checkpoint"
                )
            return {
                "inventory_sha256": inventory_digest(members),
                "current_commit_sha256": spent,
                "record_count": len(members),
            }
        if phase == "ordinary-final-history":
            prepared = members.get("ordinary-final-prepared-" + attempts[0])
            spent = members.get("ordinary-final-spent-" + attempts[0])
            released = members.pop("ordinary-released-" + attempts[0], None)
            if (
                prepared is None
                or spent != prepared
                or any(name.startswith("ordinary-released-") for name in members)
            ):
                raise RuntimeError(
                    "S21 Root has no exact spent final-retirement checkpoint"
                )
            return {
                "inventory_sha256": inventory_digest(members),
                "final_retirement_sha256": spent,
                "released_sha256": released,
                "record_count": len(members),
            }
        restoration = [
            digest
            for name, digest in members.items()
            if name.startswith("restoration-")
        ]
        if len(restoration) != 1:
            raise RuntimeError(
                "S21 recovery requires one actual original and restoration write"
            )
        return {
            "inventory_sha256": inventory_digest(members),
            "restoration_sha256": restoration[0],
            "record_count": len(members),
        }


def observe() -> dict:
    with (
        locked_store("display-recovery") as active,
        locked_store("display-archives") as archives,
        locked_store("display-retirement") as markers,
    ):
        current = active_members(active)
        archive_names = os.listdir(archives)
        marker_names = os.listdir(markers)
        if len(archive_names) > 1 or len(marker_names) != 2:
            raise RuntimeError("S21 archive case has an unexpected Root inventory")
        archived = {}
        archive_digest = None
        if archive_names:
            name = archive_names[0]
            if re.fullmatch(DIGEST + r"\.archive", name) is None:
                raise RuntimeError("S21 Root archive name is invalid")
            raw = stored_bytes(archives, name, ARCHIVE_LIMIT)
            archive_digest = hashlib.sha256(raw).hexdigest()
            if name != archive_digest + ".archive":
                raise RuntimeError("S21 Root archive content address differs")
            scope, archived = archive_members(raw)
            retirement, predecessor, adoption, reservation, inventory = scope
            if (
                any(
                    current[name] != archived[name]
                    for name in current.keys() & archived.keys()
                )
                or inventory_digest({**current, **archived}) != inventory
            ):
                raise RuntimeError(
                    "S21 Root archive did not preserve the approved inventory"
                )
            if (
                current.get(f"kept-adoption-finished-{adoption}.checkpoint")
                != reservation
            ):
                raise RuntimeError(
                    "S21 archive lost the completed replacement reservation"
                )
            for phase in ("spent", "detached"):
                name = f"{adoption}.{phase}"
                raw = stored_bytes(markers, name, 768)
                expected = "\n".join(
                    (
                        "LNKR-ROOT:1",
                        phase,
                        adoption,
                        retirement,
                        reservation,
                        predecessor,
                        inventory,
                        "",
                    )
                ).encode("ascii")
                if raw != expected:
                    raise RuntimeError(
                        "S21 Root retirement marker differs from the archive"
                    )

        # Report only digests of the stored bytes and names. Raw records never
        # leave the Root-owned qualification reader.
        def summarize(members: dict[str, str]) -> dict[str, str]:
            return {
                hashlib.sha256(name.encode("ascii")).hexdigest(): digest
                for name, digest in members.items()
            }

        return {
            "active": summarize(current),
            "archived": summarize(archived),
            "archive_sha256": archive_digest,
            "inventory_sha256": inventory_digest({**current, **archived}),
            "retirement_markers": summarize(
                {
                    name: hashlib.sha256(stored_bytes(markers, name, 768)).hexdigest()
                    for name in marker_names
                    if re.fullmatch(DIGEST + r"\.(?:spent|detached)", name)
                }
            ),
        }


def hold_recovery_read() -> dict:
    # A legitimate shared reader permits immutable archive publication but
    # blocks the separate exclusive sweep. The fixed hold is disposable-only.
    with locked_store("display-recovery"):
        entered = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        time.sleep(8)
        leaving = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    return {"entered_boot_ns": entered, "leaving_boot_ns": leaving}


def main() -> None:
    if (
        sys.argv[1:]
        not in (
            [],
            ["restoration-history"],
            ["ordinary-current-history"],
            ["ordinary-final-history"],
            ["hold-recovery-read"],
        )
        or Path(__file__) != FIXTURE / "observe-s21-archive.py"
    ):
        raise RuntimeError("S21 archive reader requires its fixed fixture")
    for path in (
        Path(__file__),
        FIXTURE / "s21_drm_connectors.py",
        *FIXTURE.parents,
        FIXTURE,
    ):
        metadata = path.lstat()
        if (
            metadata.st_uid != 0
            or metadata.st_mode & 0o022
            or not (
                stat.S_ISDIR(metadata.st_mode)
                if path == FIXTURE or path in FIXTURE.parents
                else stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1
            )
        ):
            raise RuntimeError("S21 archive fixture path is untrusted")
    spec = importlib.util.spec_from_file_location(
        "s21_archive_drm", FIXTURE / "s21_drm_connectors.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("S21 archive fixture has no independent guest guard")
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    source = guard.require_guest()
    boot = (
        guard.read_field(Path("/proc/sys/kernel/random/boot_id"), 37)
        .decode("ascii")
        .strip()
    )
    marker = guard.read_field(
        Path("/etc/linura-qualification/s21-display-qualification"), 512
    )
    if (
        re.fullmatch(
            rb"LNS21Q:1\nsource_sha="
            + source.encode("ascii")
            + rb"\nboot_id="
            + boot.encode("ascii")
            + rb"\nauthority_sha256=[0-9a-f]{64}\n",
            marker,
        )
        is None
    ):
        raise RuntimeError(
            "S21 archive fixture differs from the live qualification binding"
        )
    if sys.argv[1:] == ["hold-recovery-read"]:
        report = hold_recovery_read()
    elif sys.argv[1:]:
        report = protected_history(sys.argv[1])
    else:
        report = observe()
    report.update(
        source_sha=source,
        boot_id=boot,
        sampled_unix_ns=time.time_ns(),
        sampled_boot_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME),
    )
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, struct.error):
        raise SystemExit("S21 independent Root archive observation refused") from None
