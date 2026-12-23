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
CHECKPOINT = re.compile(r"([a-z-]{1,48})" + DIGEST + r"\.checkpoint")
PAYLOAD_LIMIT = 384 * 1024
ARCHIVE_LIMIT = 329 + 16 * (6 + 255 + PAYLOAD_LIMIT)
HISTORY_PHASES = (
    "ordinary-current-history",
    "ordinary-final-history",
    "restoration-history",
    "native-write-history",
)
CHECKPOINT_MAGIC = {
    "attempt-": b"LNRJ:1\n",
    "kept-adoption-reserved-": b"LNKR:1\n",
    "kept-adoption-spent-": b"LNKS:1\n",
    "kept-adoption-finished-": b"LNKF:1\n",
    "ordinary-final-prepared-": b"LNOJ:1\n",
    "ordinary-final-spent-": b"LNOK:1\n",
    "ordinary-released-": b"LNOL:1\n",
    "ordinary-current-prepared-": b"LNOH:1\n",
    "ordinary-current-spent-": b"LNOI:1\n",
    "ordinary-root-prepared-": b"LNOF:1\n",
    "ordinary-power-prepared-": b"LNOY:1\n",
    "ordinary-power-spent-": b"LNOZ:1\n",
    "ordinary-completion-prepared-": b"LNOQ:1\n",
    "ordinary-completion-spent-": b"LNOC:1\n",
    "ordinary-release-prepared-": b"LNOP:1\n",
    "ordinary-release-spent-": b"LNOS:1\n",
    "ordinary-successor-prepared-": b"LNOM:1\n",
    "ordinary-successor-spent-": b"LNON:1\n",
    "successor-prepared-": b"LNST:1\n",
    "successor-spent-": b"LNSX:1\n",
    "restoration-": b"LNRR:1\n",
    "finalization-": b"LNRT:1\n",
    "quiescence-": b"LNRQ:1\n",
    "retirement-": b"LNRP:1\n",
    "root-retired-held-": b"LNRH:1\n",
    "native-release-reserved-": b"LNRN:1\n",
    "native-release-spent-": b"LNRX:1\n",
    "completion-prepared-": b"LNCP:1\n",
    "completion-spent-": b"LNCS:1\n",
    "current-commit-prepared-": b"LNCQ:1\n",
    "current-commit-spent-": b"LNCC:1\n",
    "final-retirement-prepared-": b"LNCT:1\n",
    "final-retirement-spent-": b"LNCE:1\n",
    "released-current-": b"LNCZ:1\n",
    "root-power-prepared-": b"LNFP:1\n",
    "power-prepared-": b"LNPP:1\n",
    "power-spent-": b"LNPS:1\n",
}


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
            match = CHECKPOINT.fullmatch(name)
            magic = CHECKPOINT_MAGIC.get(match[1]) if match is not None else None
            if index >= 256 or magic is None:
                raise RuntimeError(
                    "S21 active recovery checkpoint inventory is invalid"
                )
            raw = stored_bytes(active, name, 47 + PAYLOAD_LIMIT)
            payload = raw[47:]
            digest = hashlib.sha256(payload)
            if (
                not raw.startswith(magic)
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
    if phase not in HISTORY_PHASES:
        raise RuntimeError("S21 Root recovery history phase is unsupported")
    with locked_store("display-recovery") as active:
        members = active_members(active)
        attempts = [
            name.removeprefix("attempt-")
            for name in members
            if name.startswith("attempt-")
        ]
        if len(attempts) != 1:
            raise RuntimeError("S21 Root recovery lacks the exact original attempt")
        if phase == "native-write-history":
            return native_write_history(active, members)
        if phase in ("ordinary-current-history", "ordinary-final-history"):
            return ordinary_history(
                active, members, attempts[0], phase == "ordinary-final-history"
            )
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


def material_fields(
    remaining: bytes, bounds: tuple[int, ...], refusal: str
) -> list[bytes]:
    fields = []
    for bound in bounds:
        size, _, body = remaining.partition(b":")
        if not re.fullmatch(rb"[1-9][0-9]{0,3}", size):
            raise RuntimeError(refusal)
        length = int(size)
        if length > bound or body[length : length + 1] != b";":
            raise RuntimeError(refusal)
        fields.append(body[:length])
        remaining = body[length + 1 :]
    if remaining:
        raise RuntimeError(refusal)
    return fields


def checkpoint_fields(
    active: int, name: str, digest: str, count: int, *, outputs: bool = False
) -> list[bytes]:
    payload = stored_bytes(active, name, 47 + PAYLOAD_LIMIT)[47:]
    if hashlib.sha256(payload).hexdigest() != digest:
        raise RuntimeError("S21 checkpoint changed during readback")
    offset = 0
    fields = []
    # The variable tail of a frame record has nine fields per output.
    maximum = count + (16 * 9 if outputs else 0)
    while offset < len(payload):
        if len(payload) - offset < 8 or len(fields) >= maximum:
            raise RuntimeError("S21 checkpoint framing is invalid")
        length = struct.unpack_from(">Q", payload, offset)[0]
        offset += 8
        if offset + length > len(payload):
            raise RuntimeError("S21 checkpoint is truncated")
        fields.append(payload[offset : offset + length])
        offset += length
    if outputs:
        if len(fields) < count or not re.fullmatch(rb"[1-9]|1[0-6]", fields[count - 1]):
            raise RuntimeError("S21 checkpoint output count is invalid")
        count += 9 * int(fields[count - 1])
    if len(fields) != count:
        raise RuntimeError("S21 checkpoint field count differs")
    return fields


def ordinary_history(
    active: int, members: dict[str, str], attempt: str, final: bool
) -> dict:
    # Each fresh recovery case has one original attempt. Its release is a
    # distinct operation. Only that release's children can prove a spend.
    refusal = "S21 Root ordinary history lacks exact release ancestry"
    releases = [
        n.removeprefix("ordinary-release-prepared-")
        for n in members
        if n.startswith("ordinary-release-prepared-")
    ]
    if len(releases) != 1 or releases[0] == attempt:
        raise RuntimeError(refusal)
    suffix = releases[0]
    original = "attempt-" + attempt
    expected: set[str] = set()

    def read(
        name: str, domain: bytes, count: int, *, outputs: bool = False
    ) -> list[bytes]:
        if name not in members:
            raise RuntimeError(refusal)
        expected.add(name)
        fields = checkpoint_fields(active, name, members[name], count, outputs=outputs)
        if fields[0] != b"linura.native-display." + domain + b".v1":
            raise RuntimeError(refusal)
        return fields

    preimage = read(original, b"recovery-preimage", 19)
    prepared = "ordinary-release-prepared-" + suffix
    release = read(prepared, b"ordinary-release", 13)
    if not release[1].startswith(b"LNOR:1;") or len(release[1]) > 4096 + 2048:
        raise RuntimeError(refusal)
    material = material_fields(
        release[1][len(b"LNOR:1;") :],
        (256, 64, 64, 64, 64, 20, 20, 64, 7, 256, 4096),
        refusal,
    )
    if (
        preimage[7] + b".checkpoint" != attempt.encode("ascii")
        or release[8] + b".checkpoint" != suffix.encode("ascii")
        or preimage[1] == release[2]
        or material[1] != preimage[7]
        or material[3] != members[original].encode("ascii")
        or material[10] != preimage[8]
    ):
        raise RuntimeError(refusal)

    def require_spent(record: str) -> None:
        spent = record.replace("-prepared-", "-spent-")
        if members.get(spent) != members[record]:
            raise RuntimeError(refusal)
        expected.add(spent)

    require_spent(prepared)
    chain = [
        ("completion", "completion", 14),
        ("power", "power-retirement", 10),
        ("root", "root-retirement", 10),
        ("current", "current-commit", 13),
    ]
    if final:
        chain.append(("final", "final-retirement", 10))
    for kind, domain, count in chain:
        parent = members[prepared]
        prepared = "ordinary-" + kind + "-prepared-" + suffix
        fields = read(
            prepared, b"ordinary-" + domain.encode("ascii"), count, outputs=True
        )
        if hashlib.sha256(fields[1]).hexdigest() != parent:
            raise RuntimeError(refusal)
        if kind != "root":
            require_spent(prepared)

    result: dict[str, str | None] = {}
    if final:
        released = "ordinary-released-" + suffix
        if released in members:
            fields = read(released, b"ordinary-released-current", 7)
            if hashlib.sha256(fields[1]).hexdigest() != members[prepared]:
                raise RuntimeError(refusal)
        result["released_sha256"] = members.get(released)
        result["final_retirement_sha256"] = members[prepared]
    else:
        result["current_commit_sha256"] = members[prepared]
    if expected != members.keys():
        raise RuntimeError(refusal)
    # Compare exactly the same inventory before and after the publication.
    inventory = {
        name: digest
        for name, digest in members.items()
        if not name.startswith("ordinary-released-")
    }
    return {
        **result,
        "inventory_sha256": inventory_digest(inventory),
        "record_count": len(inventory),
    }


def restoration_parent(material: bytes) -> dict[str, str]:
    # Read the bounded LNRI framing directly from the reservation. Expose
    # digests only, never the saved layouts, login or native recovery bytes.
    refusal = "S21 interrupted restoration has malformed parent material"
    if not material.startswith(b"LNRI:1;") or len(material) > 12 * 1024:
        raise RuntimeError(refusal)
    fields = material_fields(
        material[len(b"LNRI:1;") :], (256, 64, 64, 64, 4096, 4096, 16 * 84), refusal
    )
    request, dispatch, checkpoint, guard, original, replacement, pairs = fields
    prefix, _, suffix = replacement.partition(b";")
    lock, _, layout = suffix.partition(b";")
    if (
        not re.fullmatch(rb"request:v010:display-layout:[0-9a-f]{64}", request)
        or any(
            not re.fullmatch(rb"[0-9a-f]{64}", digest) or int(digest, 16) == 0
            for digest in (dispatch, checkpoint, guard)
        )
        or not original.startswith(b"LNDI:1;")
        or prefix != b"LNDI:1"
        or not lock
        or not layout
        or not pairs.endswith(b";")
    ):
        raise RuntimeError(refusal)
    return {
        "parent_request_sha256": hashlib.sha256(request).hexdigest(),
        "parent_dispatch": dispatch.decode("ascii"),
        "parent_checkpoint": checkpoint.decode("ascii"),
        "parent_intent_sha256": hashlib.sha256(original).hexdigest(),
        "writer_lock_sha256": hashlib.sha256(lock).hexdigest(),
    }


def native_write_history(active: int, members: dict[str, str]) -> dict:
    records: dict[str, dict[str, str | int]] = {}
    kinds = {
        "attempt-": (19, b"linura.native-display.recovery-preimage.v1"),
        "restoration-": (9, b"linura.native-display.restoration-reservation.v1"),
    }
    for name, digest in members.items():
        match = CHECKPOINT.fullmatch(name)
        if match is None or match[1] not in kinds or match[1] in records:
            raise RuntimeError(
                "S21 interrupted native write has unrelated Root records"
            )
        prefix = match[1]
        count, domain = kinds[prefix]
        fields = checkpoint_fields(active, name, digest, count)
        transaction, dispatch = fields[1].decode("ascii"), fields[7].decode("ascii")
        if (
            fields[0] != domain
            or re.fullmatch("transaction:v1:" + DIGEST, transaction) is None
            or prefix + dispatch + ".checkpoint" != name
        ):
            raise RuntimeError(
                "S21 interrupted native write checkpoint identity differs"
            )
        records[prefix] = {
            "transaction_id": transaction,
            "dispatch": dispatch,
            "sha256": digest,
        }
        if prefix == "attempt-":
            if re.fullmatch(rb"[1-9][0-9]{0,19}", fields[9]) is None:
                raise RuntimeError(
                    "S21 interrupted native write checkpoint has no original deadline"
                )
            records[prefix].update(
                expires_unix_ms=int(fields[9]),
                intent_sha256=hashlib.sha256(fields[8]).hexdigest(),
            )
        else:
            records[prefix].update(restoration_parent(fields[8]))
    return {
        "original": records["attempt-"],
        "restoration": records.get("restoration-"),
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


def archive_action(arguments: list[str]) -> str | None:
    if not arguments:
        return None
    if len(arguments) != 1 or arguments[0] not in (
        *HISTORY_PHASES,
        "hold-recovery-read",
    ):
        raise RuntimeError("S21 archive reader requires its fixed fixture")
    return arguments[0]


def main() -> None:
    action = archive_action(sys.argv[1:])
    if Path(__file__) != FIXTURE / "observe-s21-archive.py":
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
    if action == "hold-recovery-read":
        report = hold_recovery_read()
    elif action is not None:
        report = protected_history(action)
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
