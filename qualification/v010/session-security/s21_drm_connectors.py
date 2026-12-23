"""Sample kernel connector identity and connection status in the S21 guest."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import fcntl
import gc
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Callable, Iterator

SOURCE = Path("/opt/linura-source/qualification/v010/session-security")
GUEST_OBSERVER = f"sudo -n /usr/bin/python3 -I -S {SOURCE}/s21_drm_connectors.py"
DRM = Path("/sys/class/drm")
DRM_NODES = Path("/dev/dri")
DEVICES = Path("/sys/devices")
VIRTIO_PCI = Path("/sys/bus/pci/drivers/virtio-pci")
VIRTIO_GPU = Path("/sys/bus/virtio/drivers/virtio_gpu")
GPU_BDF = "0000:01:00.0"
BOOT = Path("/proc/sys/kernel/random/boot_id")
UEVENT = Path("/sys/kernel/uevent_seqnum")
CONNECTOR = re.compile(r"(card(?:0|[1-9][0-9]{0,2}))-Virtual-([12])")
DEADLINE_NS = 2_000_000_000
# The host never forwards guest stderr or parses failed stdout as evidence.
# SSH preserves the fixed observer's exit status for these diagnostic labels.
SCANOUT_REFUSALS = {
    81: "S21 DRM disconnected connector retains an active CRTC",
    82: "S21 DRM scanout connector identity differs",
    83: "S21 DRM active scanout has incomplete native mode evidence",
    84: "S21 DRM changed during connector observation",
    85: "S21 DRM scanout remained unstable within its deadline",
    86: "S21 DRM CRTC active property is unsupported",
}
# Linux x86-64 DRM_IOWR ioctl for drm_mode_get_connector. All input pointers
# and counts are zero, requesting detection without allocating mode arrays.
GET_CONNECTOR = 0xC05064A7
CONNECTOR_FIELDS = struct.Struct("=4I")
GET_ENCODER = 0xC01464A6
GET_CRTC = 0xC06864A1
GET_PROPERTY = 0xC04064AA
GET_OBJECT_PROPERTIES = 0xC02064B9
SET_CLIENT_CAPABILITY = 0x4010640D
CRTC_OBJECT_TYPE = 0xCCCCCCCC
ATOMIC_CLIENT = 3
ATOMIC_RANGE_PROPERTY = 0x80000002
MAX_CRTC_PROPERTIES = 32
ENCODER_FIELDS = struct.Struct("=5I")
CRTC_FIELDS = struct.Struct("=Q7I")
MODE_FIELDS = struct.Struct("=I10H3I32s")
OBJECT_PROPERTIES = struct.Struct("=QQIII4x")
PROPERTY_METADATA = struct.Struct("=QQII32sII")


def read_field(path: Path, limit: int) -> bytes:
    descriptor = os.open(
        path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    )
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("S21 DRM field is not a kernel-owned attribute")
        raw = stream.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise RuntimeError("S21 DRM attribute exceeded its read bound")
    return raw


def number(raw: bytes, maximum: int) -> int:
    if re.fullmatch(rb"[1-9][0-9]{0,19}\n", raw) is None or int(raw) > maximum:
        raise RuntimeError("S21 DRM attribute has an unsupported numeric identity")
    return int(raw)


def require_virtio_gpu(card: Path) -> None:
    # The virtio DRM device is parented by the PCI DMA device. The actual
    # virtio_gpu driver binds its child, while the parent binds virtio-pci.
    pci = (card / "device").resolve(strict=True)
    if (
        pci.name != GPU_BDF
        or not pci.is_relative_to(DEVICES)
        or card.parent != pci / "drm"
        or (pci / "driver").resolve(strict=True) != VIRTIO_PCI
        or read_field(pci / "vendor", 16) != b"0x1af4\n"
        or read_field(pci / "device", 16) != b"0x1050\n"
    ):
        raise RuntimeError("S21 DRM card is not the pinned virtio PCI device")
    children = []
    with os.scandir(pci) as entries:
        for index, entry in enumerate(entries):
            if index >= 128:
                raise RuntimeError("S21 DRM PCI device inventory exceeded its bound")
            if re.fullmatch(r"virtio(?:0|[1-9][0-9]{0,3})", entry.name):
                if not entry.is_dir(follow_symlinks=False):
                    raise RuntimeError("S21 DRM virtio child is not a native device")
                children.append(Path(entry.path))
    if (
        len(children) != 1
        or (children[0] / "driver").resolve(strict=True) != VIRTIO_GPU
    ):
        raise RuntimeError("S21 DRM PCI device lacks its unique virtio GPU driver")


def detect_connector(descriptor: int, connector: int, head: int) -> bytes:
    request = bytearray(80)
    CONNECTOR_FIELDS.pack_into(request, 48, connector, 0, 0, 0)
    fcntl.ioctl(descriptor, GET_CONNECTOR, request, True)
    actual_id, connector_type, type_id, connection = CONNECTOR_FIELDS.unpack_from(
        request, 48
    )
    if actual_id != connector or connector_type != 15 or type_id != head + 1:
        raise RuntimeError("S21 DRM queried connector identity differs")
    if connection == 1:
        return b"connected\n"
    if connection == 2:
        return b"disconnected\n"
    raise RuntimeError("S21 DRM queried connector status is unknown")


def detect_connectors(
    card: Path, identity: bytes, connectors: list[int]
) -> list[bytes]:
    descriptor = os.open(
        DRM_NODES / card.name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
    )
    try:
        info = os.fstat(descriptor)
        device = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}\n".encode("ascii")
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or device != identity:
            raise RuntimeError("S21 DRM primary device node differs")
        return [
            detect_connector(descriptor, connector, head)
            for head, connector in enumerate(connectors)
        ]
    finally:
        os.close(descriptor)


def connector_rows(*, detect: bool = False) -> tuple[str, list[dict]]:
    names: list[str] = []
    with os.scandir(DRM) as entries:
        for index, entry in enumerate(entries):
            if index >= 32:
                raise RuntimeError("S21 DRM device inventory exceeded its bound")
            if re.match(r"card[0-9]+-", entry.name):
                names.append(entry.name)
    names.sort()
    if len(names) != 2:
        raise RuntimeError("S21 DRM requires both kernel connector objects")
    first, second = (CONNECTOR.fullmatch(name) for name in names)
    if (
        first is None
        or second is None
        or first[1] != second[1]
        or (first[2], second[2]) != ("1", "2")
    ):
        raise RuntimeError("S21 DRM connector names do not match its single virtio GPU")
    card = (DRM / first[1]).resolve(strict=True)
    if not card.is_relative_to(DEVICES):
        raise RuntimeError("S21 DRM card is not a native kernel device")
    require_virtio_gpu(card)
    identity = read_field(card / "dev", 16)
    if re.fullmatch(rb"226:(?:0|[1-9][0-9]{0,2})\n", identity) is None:
        raise RuntimeError("S21 DRM primary device identity is unsupported")
    paths = []
    for name in names:
        directory = (DRM / name).resolve(strict=True)
        if directory.parent != card or directory.name != name:
            raise RuntimeError("S21 DRM connector belongs to a different card")
        paths.append(directory)
    connectors = [
        number(read_field(path / "connector_id", 12), 2**32 - 1) for path in paths
    ]
    if connectors[0] == connectors[1]:
        raise RuntimeError("S21 DRM connector identities overlap")
    statuses = (
        detect_connectors(card, identity, connectors)
        if detect
        else [read_field(path / "status", 16) for path in paths]
    )
    rows = []
    for head, (connector, status) in enumerate(zip(connectors, statuses, strict=True)):
        if status not in (b"connected\n", b"disconnected\n"):
            raise RuntimeError("S21 DRM connector status is unknown")
        rows.append(
            dict(
                head=head,
                connector_id=connector,
                status=status.decode("ascii").rstrip(),
            )
        )
    return identity.decode("ascii").rstrip(), rows


def _crtc_active(descriptor: int, crtc_id: int) -> bool:
    property_ids = (ctypes.c_uint32 * MAX_CRTC_PROPERTIES)()
    property_values = (ctypes.c_uint64 * MAX_CRTC_PROPERTIES)()
    request = bytearray(
        OBJECT_PROPERTIES.pack(
            ctypes.addressof(property_ids),
            ctypes.addressof(property_values),
            MAX_CRTC_PROPERTIES,
            crtc_id,
            CRTC_OBJECT_TYPE,
        )
    )
    fcntl.ioctl(descriptor, GET_OBJECT_PROPERTIES, request, True)
    _, _, count, actual_crtc, kind = OBJECT_PROPERTIES.unpack(request)
    if (
        not 0 < count <= MAX_CRTC_PROPERTIES
        or (actual_crtc, kind) != (crtc_id, CRTC_OBJECT_TYPE)
        or 0 in property_ids[:count]
        or len(set(property_ids[:count])) != count
    ):
        raise RuntimeError("S21 DRM CRTC property inventory is unsupported")
    active = None
    for property_id, value in zip(
        property_ids[:count], property_values[:count], strict=True
    ):
        metadata = bytearray(PROPERTY_METADATA.pack(0, 0, property_id, 0, b"", 0, 0))
        fcntl.ioctl(descriptor, GET_PROPERTY, metadata, True)
        _, _, actual_id, flags, name, values, enums = PROPERTY_METADATA.unpack(metadata)
        if actual_id != property_id:
            raise RuntimeError("S21 DRM CRTC property identity differs")
        if name.rstrip(b"\0") == b"ACTIVE":
            if (
                active is not None
                or flags != ATOMIC_RANGE_PROPERTY
                or (values, enums) != (2, 0)
                or value not in (0, 1)
            ):
                raise RuntimeError("S21 DRM CRTC active property is unsupported")
            active = bool(value)
    if active is None:
        raise RuntimeError("S21 DRM CRTC lacks atomic active state")
    return active


def _scanout(descriptor: int, connector: dict) -> dict:
    request = bytearray(80)
    # The kernel's count-only form avoids a forced reprobe. Retain storage
    # for exactly one mode through the ioctl and never follow returned pointers.
    scratch = ctypes.create_string_buffer(MODE_FIELDS.size)
    struct.pack_into("=Q", request, 8, ctypes.addressof(scratch))
    struct.pack_into("=I", request, 32, 1)
    CONNECTOR_FIELDS.pack_into(request, 48, connector["connector_id"], 0, 0, 0)
    fcntl.ioctl(descriptor, GET_CONNECTOR, request, True)
    identity, kind, index, connection = CONNECTOR_FIELDS.unpack_from(request, 48)
    expected_connection = 1 if connector["status"] == "connected" else 2
    if (identity, kind, index, connection) != (
        connector["connector_id"],
        15,
        connector["head"] + 1,
        expected_connection,
    ):
        raise RuntimeError("S21 DRM scanout connector identity differs")
    encoder_id = struct.unpack_from("=I", request, 44)[0]
    result: dict[str, int | dict[str, int] | None] = {
        "connector_id": identity,
        "encoder_id": encoder_id,
        "crtc_id": 0,
        "mode": None,
    }
    if not encoder_id:
        return result
    encoder = bytearray(ENCODER_FIELDS.pack(encoder_id, 0, 0, 0, 0))
    fcntl.ioctl(descriptor, GET_ENCODER, encoder, True)
    actual_encoder, _, crtc_id, _, _ = ENCODER_FIELDS.unpack(encoder)
    if actual_encoder != encoder_id:
        raise RuntimeError("S21 DRM scanout encoder identity differs")
    if not crtc_id:
        return result
    crtc = bytearray(104)
    CRTC_FIELDS.pack_into(crtc, 0, 0, 0, crtc_id, 0, 0, 0, 0, 0)
    fcntl.ioctl(descriptor, GET_CRTC, crtc, True)
    _, _, actual_crtc, framebuffer, x, y, _, valid = CRTC_FIELDS.unpack_from(crtc)
    if actual_crtc != crtc_id or valid not in (0, 1):
        raise RuntimeError("S21 DRM scanout CRTC identity differs")
    result["crtc_id"] = crtc_id
    # GETCRTC exposes configured mode and primary framebuffer even while
    # atomic DPMS is off. Require the separate live CRTC ACTIVE property.
    if not _crtc_active(descriptor, crtc_id):
        return result
    clock, width, _, _, htotal, _, height, _, _, vtotal, _, refresh, flags, _, _ = (
        MODE_FIELDS.unpack_from(crtc, CRTC_FIELDS.size)
    )
    if expected_connection != 1:
        raise RuntimeError("S21 DRM disconnected connector retains an active CRTC")
    if (
        not valid
        or not framebuffer
        or not clock
        or not 0 < width <= htotal
        or not 0 < height <= vtotal
    ):
        raise RuntimeError("S21 DRM active scanout has incomplete native mode evidence")
    result["mode"] = dict(
        framebuffer_id=framebuffer,
        x=x,
        y=y,
        width=width,
        height=height,
        htotal=htotal,
        vtotal=vtotal,
        clock_khz=clock,
        refresh_hz=refresh,
        flags=flags,
    )
    return result


def _scanout_rows(device: str, connectors: list[dict]) -> list[dict]:
    # connector_rows already verifies the two sysfs objects and virtio driver.
    # Independently bind the opened primary node to that canonical dev_t.
    minor = device.split(":", 1)[1]
    descriptor = os.open(
        DRM_NODES / f"card{minor}",
        os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
    )
    try:
        info = os.fstat(descriptor)
        actual = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or actual != device:
            raise RuntimeError("S21 DRM scanout primary device node differs")
        # This enables visibility of atomic properties on this read-only fd.
        # The observer never requests DRM master, a lease or a modeset.
        fcntl.ioctl(
            descriptor, SET_CLIENT_CAPABILITY, struct.pack("=QQ", ATOMIC_CLIENT, 1)
        )
        return [_scanout(descriptor, connector) for connector in connectors]
    finally:
        os.close(descriptor)


def _routes_without_framebuffer(scanouts: list[dict]) -> list[tuple]:
    return [
        (
            row["connector_id"],
            row["encoder_id"],
            row["crtc_id"],
            None
            if row["mode"] is None
            else {
                key: value
                for key, value in row["mode"].items()
                if key != "framebuffer_id"
            },
        )
        for row in scanouts
    ]


def sample(source_sha: str, *, scanout: bool = False) -> dict:
    if re.fullmatch(r"[0-9a-f]{40}", source_sha) is None or int(source_sha, 16) == 0:
        raise RuntimeError("S21 DRM observation requires an exact source identity")
    started_wall = time.time_ns()
    started_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    boot = read_field(BOOT, 64)
    if (
        re.fullmatch(
            rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n",
            boot,
        )
        is None
        or boot == b"00000000-0000-0000-0000-000000000000\n"
    ):
        raise RuntimeError("S21 DRM observation requires a native boot identity")
    # Virtio can publish a DRM event before consumers refresh the connector's
    # cached sysfs status. Keep the kernel-only probe single-shot. For scanout
    # inspection a framebuffer may flip while the active output inventory is
    # unchanged. Discard that entire read and take a fresh, complete sample of
    # the same card and connectors inside the first attempt's deadline.
    device, rows = connector_rows(detect=not scanout)
    sampled_wall, sampled_boot = started_wall, started_boot
    previous_sequence = 0
    anchored_routes = None
    for _ in range(3 if scanout else 1):
        sequence = number(read_field(UEVENT, 24), 2**64 - 1)
        if sequence < previous_sequence:
            raise RuntimeError("S21 DRM changed during connector observation")
        scanouts = _scanout_rows(device, rows) if scanout else None
        if scanouts is not None:
            routes = _routes_without_framebuffer(scanouts)
            if anchored_routes is not None and anchored_routes != routes:
                raise RuntimeError("S21 DRM changed during connector observation")
            anchored_routes = routes
        if connector_rows() != (device, rows):
            raise RuntimeError("S21 DRM changed during connector observation")
        other_scanouts = _scanout_rows(device, rows) if scanout else None
        if (
            scanouts is not None
            and other_scanouts is not None
            and anchored_routes != _routes_without_framebuffer(other_scanouts)
        ):
            raise RuntimeError("S21 DRM changed during connector observation")
        later_sequence = number(read_field(UEVENT, 24), 2**64 - 1)
        if (
            (not scanout and later_sequence != sequence)
            or later_sequence < sequence
            or read_field(BOOT, 64) != boot
        ):
            raise RuntimeError("S21 DRM changed during connector observation")
        ended_wall = time.time_ns()
        ended_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        if not (
            started_wall <= sampled_wall <= ended_wall < started_wall + DEADLINE_NS
            and started_boot <= sampled_boot <= ended_boot < started_boot + DEADLINE_NS
        ):
            raise RuntimeError("S21 DRM connector observation expired")
        if later_sequence == sequence and other_scanouts == scanouts:
            break
        previous_sequence = later_sequence
        sampled_wall, sampled_boot = ended_wall, ended_boot
        if connector_rows() != (device, rows):
            raise RuntimeError("S21 DRM changed during connector observation")
    else:
        raise RuntimeError("S21 DRM scanout remained unstable within its deadline")
    evidence = dict(
        schema_version=1,
        claim="kernel-connector-connection-only",
        source_sha=source_sha,
        boot_id=boot.decode("ascii").rstrip(),
        uevent_sequence=sequence,
        sampled_unix_ns=sampled_wall,
        sampled_boot_ns=sampled_boot,
        drm_device=device,
        connectors=rows,
    )
    if scanouts is not None:
        evidence["claim"] = "kernel-scanout-state-only"
        evidence["scanouts"] = scanouts
    return evidence


def verify_hotplug(
    initial: dict, disconnected: dict, restored: dict, *, source_sha: str, boot_id: str
) -> None:
    """Verify one runner's closed primary/secondary connector transition."""
    _verify_samples([initial, disconnected, restored], source_sha, boot_id)


def _verify_samples(
    snapshots: list[dict],
    source_sha: str,
    boot_id: str,
    states: tuple[str, ...] = ("connected", "disconnected", "connected"),
    *,
    waiting_for_event: bool = False,
) -> None:
    keys = {
        "schema_version",
        "claim",
        "source_sha",
        "boot_id",
        "drm_device",
        "uevent_sequence",
        "sampled_unix_ns",
        "sampled_boot_ns",
        "connectors",
    }
    if (
        not 1 <= len(snapshots) <= 3
        or re.fullmatch(r"[0-9a-f]{40}", source_sha) is None
        or int(source_sha, 16) == 0
        or re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot_id) is None
        or boot_id == "00000000-0000-0000-0000-000000000000"
    ):
        raise RuntimeError("S21 DRM case requires a pinned source and guest boot")
    seen = None
    previous = None
    for snapshot, secondary in zip(snapshots, states[: len(snapshots)], strict=True):
        if (
            not isinstance(snapshot, dict)
            or set(snapshot) != keys
            or type(snapshot["schema_version"]) is not int
            or snapshot["schema_version"] != 1
            or snapshot["claim"] != "kernel-connector-connection-only"
            or snapshot["source_sha"] != source_sha
            or snapshot["boot_id"] != boot_id
            or not isinstance(snapshot["drm_device"], str)
            or re.fullmatch(r"226:(?:0|[1-9][0-9]{0,2})", snapshot["drm_device"])
            is None
        ):
            raise RuntimeError("S21 DRM case snapshot identity or shape differs")
        clocks = tuple(
            snapshot[name]
            for name in ("uevent_sequence", "sampled_unix_ns", "sampled_boot_ns")
        )
        if any(type(value) is not int or not 0 < value < 2**64 for value in clocks):
            raise RuntimeError("S21 DRM case clocks are unsupported")
        if previous is not None and (
            clocks[0] < previous[0]
            or (clocks[0] == previous[0] and not waiting_for_event)
            or any(
                later <= earlier
                for earlier, later in zip(previous[1:], clocks[1:], strict=True)
            )
        ):
            raise RuntimeError(
                "S21 DRM case requires a new kernel event and fresh clocks"
            )
        if previous is not None and any(
            later - earlier >= DEADLINE_NS
            for earlier, later in zip(previous[1:], clocks[1:], strict=True)
        ):
            raise RuntimeError("S21 DRM case exceeded its original observation window")
        previous = clocks
        rows = snapshot["connectors"]
        if not isinstance(rows, list) or len(rows) != 2:
            raise RuntimeError("S21 DRM case requires exactly two connector identities")
        for head, (row, status) in enumerate(
            zip(rows, ("connected", secondary), strict=True)
        ):
            if (
                not isinstance(row, dict)
                or set(row) != {"head", "connector_id", "status"}
                or type(row["head"]) is not int
                or row["head"] != head
                or type(row["connector_id"]) is not int
                or not 0 < row["connector_id"] < 2**32
                or row["status"] != status
            ):
                raise RuntimeError(
                    "S21 DRM case connector identity or postcondition differs"
                )
        connectors = (
            snapshot["drm_device"],
            rows[0]["connector_id"],
            rows[1]["connector_id"],
        )
        if connectors[1] == connectors[2] or (seen is not None and seen != connectors):
            raise RuntimeError("S21 DRM case substituted a kernel connector")
        seen = connectors


def _secondary_state(snapshot: dict) -> str:
    if not isinstance(snapshot, dict):
        raise RuntimeError("S21 DRM connector inventory is unavailable")
    rows = snapshot.get("connectors")
    if not isinstance(rows, list) or len(rows) != 2 or not isinstance(rows[1], dict):
        raise RuntimeError("S21 DRM connector inventory is unavailable")
    state = rows[1].get("status")
    if state not in ("connected", "disconnected"):
        raise RuntimeError("S21 DRM secondary connector state is unknown")
    return state


def _after_hotplug(
    observe: Callable[[float], dict],
    before: dict,
    state: str,
    deadline: float,
    source_sha: str,
    boot_id: str,
) -> dict:
    old_state = _secondary_state(before)
    previous = before
    pending = 0
    event_advanced = False
    while time.monotonic() < deadline:
        try:
            observed = observe(deadline)
        except RuntimeError:
            if time.monotonic() < deadline:
                raise
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        observed_state = _secondary_state(observed)
        waiting_for_event = observed_state != state
        # The kernel can publish the event after QEMU acknowledges the action.
        # Only the same live guest, card and unchanged connector state may wait
        # for that event. Keep the original sample and absolute deadline.
        _verify_samples(
            [before, observed],
            source_sha,
            boot_id,
            (old_state, old_state if waiting_for_event else state),
            waiting_for_event=waiting_for_event,
        )
        if previous is not before:
            _verify_samples(
                [previous, observed],
                source_sha,
                boot_id,
                (old_state, observed_state),
                waiting_for_event=True,
            )
        if not waiting_for_event:
            return observed
        pending += 1
        event_advanced |= observed["uevent_sequence"] > before["uevent_sequence"]
        previous = observed
        time.sleep(min(0.01, remaining))
    event = "new event" if event_advanced else "no new event"
    raise RuntimeError(
        f"S21 DRM {old_state} to {state} expired with {pending} unchanged reads and {event}"
    )


def run_hotplug(
    change: Callable[[str, float], None],
    observe: Callable[[float], dict],
    *,
    source_sha: str,
    boot_id: str,
) -> dict:
    """Observe the runner-owned guest separately after each fixed console action.

    The orchestrator supplies the actual pinned QEMU console and private guest
    transport. Both are tied to one runner-owned disposable launch. The read
    callback must respect the absolute host monotonic deadline it receives.
    The case proves kernel connector transitions.
    """
    deadline = time.monotonic() + DEADLINE_NS / 1_000_000_000
    snapshots = [observe(deadline)]
    if time.monotonic() >= deadline:
        raise RuntimeError("S21 DRM hotplug baseline exceeded its deadline")
    _verify_samples(snapshots, source_sha, boot_id)
    for action, state in (
        ("disconnect-secondary", "disconnected"),
        ("reconnect-secondary", "connected"),
    ):
        deadline = time.monotonic() + DEADLINE_NS / 1_000_000_000
        change(action, deadline)
        if time.monotonic() >= deadline:
            raise RuntimeError("S21 DRM hotplug action exceeded its deadline")
        snapshots.append(
            _after_hotplug(observe, snapshots[-1], state, deadline, source_sha, boot_id)
        )
        # Missing or ambiguous independent postconditions stop the sequence.
        # In particular, an ACK alone cannot admit the reconnect.
        _verify_samples(snapshots, source_sha, boot_id)
    return dict(
        case="kernel-secondary-hotplug",
        source_sha=source_sha,
        boot_id=boot_id,
        snapshots=snapshots,
    )


def require_guest() -> str:
    # Import the fixed root-owned guard, never a client-selected module.
    helper = SOURCE / "provision-native-session.py"
    for path in (helper, *helper.parents):
        current = path.lstat()
        trusted_type = (
            stat.S_ISREG(current.st_mode) and current.st_nlink == 1
            if path == helper
            else stat.S_ISDIR(current.st_mode)
        )
        if not trusted_type or current.st_uid != 0 or current.st_mode & 0o022:
            raise RuntimeError("S21 DRM guest guard is untrusted")
    spec = importlib.util.spec_from_file_location("s21_drm_guest", helper)
    if spec is None or spec.loader is None:
        raise RuntimeError("S21 DRM guest guard is unavailable")
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    guard.require_disposable_guest()
    guard.require_root_file(guard.SOURCE_SHA_FILE)
    return read_field(guard.SOURCE_SHA_FILE, 41).decode("ascii").removesuffix("\n")


def _closed_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate S21 DRM observation field")
        result[key] = value
    return result


def _ssh_file(path: Path) -> Path:
    if not path.is_absolute() or re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) is None:
        raise RuntimeError("S21 DRM SSH input path is unsupported")
    info = path.lstat()
    if (
        path.resolve(strict=True) != path
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_nlink != 1
        or info.st_mode & 0o077
        or not 0 < info.st_size <= 4096
    ):
        raise RuntimeError("S21 DRM SSH input must be private and runner-owned")
    return path


def _display_console_module():
    # Isolated Python does not put the source directory on the module path.
    sibling = Path(__file__).resolve().with_name("display_console.py")
    spec = importlib.util.spec_from_file_location("s21_display_console", sibling)
    if spec is None or spec.loader is None:
        raise RuntimeError("S21 display console adapter is unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _guest_ssh(args: argparse.Namespace) -> list[str]:
    return [
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-i",
        str(_ssh_file(args.ssh_identity)),
        "-p",
        "2223",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        f"UserKnownHostsFile={_ssh_file(args.known_hosts)}",
        "-o",
        "UpdateHostKeys=no",
        "linura@127.0.0.1",
        GUEST_OBSERVER,
    ]


@contextmanager
def ordinary_ssh(args: argparse.Namespace) -> Iterator[list[str]]:
    """Authenticate transport before the two-second display release window."""
    *ssh, destination, _ = _guest_ssh(args)
    with tempfile.TemporaryDirectory(prefix="ssh-", dir=args.qmp_socket.parent) as tmp:
        socket = Path(tmp) / "control"
        control = ["-o", f"ControlPath={socket}"]
        deadline = time.monotonic() + 3
        with subprocess.Popen(
            [
                *ssh,
                *control,
                "-M",
                "-N",
                "-o",
                "ControlPersist=no",
                "-o",
                "ConnectTimeout=3",
                destination,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        ) as master:
            try:
                # OpenSSH exposes its control socket only after authentication.
                while True:
                    if master.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("S21 ordinary SSH transport unavailable")
                    try:
                        info = socket.lstat()
                    except FileNotFoundError:
                        time.sleep(0.01)
                        continue
                    if (
                        not stat.S_ISSOCK(info.st_mode)
                        or info.st_uid != os.getuid()
                        or info.st_mode & 0o077
                    ):
                        raise RuntimeError("S21 ordinary SSH socket is untrusted")
                    break
                # Separate remote commands still open new SSH channels. A
                # disconnected master fails closed instead of dialing again
                # during an already-spent native window.
                yield [*ssh, *control, "-o", "ProxyCommand=/usr/bin/false", destination]
            finally:
                if master.poll() is None:
                    master.terminate()
                    try:
                        master.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        master.kill()
                        master.wait(timeout=1)


def _host_hotplug(args: argparse.Namespace) -> dict:
    adapter = _display_console_module()
    ssh = _guest_ssh(args)
    with adapter.DisplayConsole(args.display_bus_socket, args.qemu_pid) as console:
        console.require_disposable_launch(time.monotonic() + 2)

        def observe(deadline: float, *, scanout: bool = False) -> dict:
            console.require_current(deadline)
            command = [*ssh[:-1], ssh[-1] + " observe-scanout"] if scanout else ssh
            raw = adapter.bounded_command(
                command,
                deadline,
                refusals=SCANOUT_REFUSALS if scanout else None,
                scanout=scanout,
            )
            report = json.loads(raw, object_pairs_hook=_closed_pairs)
            if not isinstance(report, dict):
                raise RuntimeError(
                    "S21 DRM guest response must be a single observation"
                )
            console.require_current(deadline)
            return report

        # QEMU starts with only its primary scanout connected. Establish the
        # expected precondition on this independently identified guest before
        # exercising the transition. This setup does not count as case proof.
        initial = observe(time.monotonic() + 2)
        secondary = _secondary_state(initial)
        _verify_samples([initial], args.source_sha, args.boot_id, (secondary,))
        if secondary == "disconnected":
            deadline = time.monotonic() + 2
            # The primary is already independently confirmed connected. A
            # second rapid scanout update could race the guest clearing the
            # shared virtio display-event bit. Send just one config change.
            console.change("reconnect-secondary", deadline)
            _after_hotplug(
                observe, initial, "connected", deadline, args.source_sha, args.boot_id
            )

        result = run_hotplug(
            console.change,
            observe,
            source_sha=args.source_sha,
            boot_id=args.boot_id,
        )
        restored = result["snapshots"][-1]
        deadline = time.monotonic() + DEADLINE_NS / 1_000_000_000
        scanout = observe(deadline, scanout=True)
        verify_scanout(scanout, args.source_sha, args.boot_id)
        if (
            scanout["drm_device"] != restored["drm_device"]
            or scanout["connectors"] != restored["connectors"]
            or scanout["uevent_sequence"] < restored["uevent_sequence"]
            or any(
                scanout[clock] <= restored[clock]
                for clock in ("sampled_unix_ns", "sampled_boot_ns")
            )
            or time.monotonic() >= deadline
        ):
            raise RuntimeError(
                "S21 KMS scanout differs from the restored connector scope"
            )
        result["restored_scanout"] = scanout
        return result


def qualification_connector_transition(args: argparse.Namespace, action: str) -> dict:
    """Observe one fixed connector change against the same disposable guest."""
    state = {
        "disconnect-secondary": "disconnected",
        "reconnect-secondary": "connected",
    }[action]
    original = "connected" if state == "disconnected" else "disconnected"
    adapter = _display_console_module()
    ssh = _guest_ssh(args)
    with adapter.DisplayConsole(args.display_bus_socket, args.qemu_pid) as console:
        deadline = time.monotonic() + DEADLINE_NS / 1_000_000_000
        console.require_disposable_launch(deadline)

        def observe(until: float) -> dict:
            console.require_current(until)
            raw = adapter.bounded_command(ssh, until)
            report = json.loads(raw, object_pairs_hook=_closed_pairs)
            if not isinstance(report, dict):
                raise RuntimeError(
                    "S21 DRM guest response must be a single observation"
                )
            return report

        before = observe(deadline)
        _verify_samples([before], args.source_sha, args.boot_id, (original,))
        console.change(action, deadline)
        after = _after_hotplug(
            observe, before, state, deadline, args.source_sha, args.boot_id
        )
        console.require_current(deadline)
        return {"before": before, "after": after}


def verify_scanout(report: dict, source_sha: str, boot_id: str) -> None:
    if report.get("claim") != "kernel-scanout-state-only":
        raise RuntimeError("S21 DRM scanout report has another purpose")
    snapshot = dict(report)
    scanouts = snapshot.pop("scanouts", None)
    snapshot["claim"] = "kernel-connector-connection-only"
    _verify_samples([snapshot], source_sha, boot_id, (_secondary_state(snapshot),))
    if not isinstance(scanouts, list) or len(scanouts) != 2:
        raise RuntimeError("S21 DRM scanout report lacks the two kernel routes")

    def bounded(value, maximum: int, minimum: int = 0) -> bool:
        return type(value) is int and minimum <= value <= maximum

    for route, connector in zip(scanouts, snapshot["connectors"], strict=True):
        if (
            not isinstance(route, dict)
            or set(route) != {"connector_id", "encoder_id", "crtc_id", "mode"}
            or not bounded(route["connector_id"], 2**32 - 1, 1)
            or route["connector_id"] != connector["connector_id"]
            or not bounded(route["encoder_id"], 2**32 - 1)
            or not bounded(route["crtc_id"], 2**32 - 1)
            or (not route["encoder_id"] and route["crtc_id"])
        ):
            raise RuntimeError("S21 DRM scanout route differs from its connector")
        mode = route["mode"]
        if mode is None:
            continue
        if (
            not isinstance(mode, dict)
            or set(mode)
            != {
                "framebuffer_id",
                "x",
                "y",
                "width",
                "height",
                "htotal",
                "vtotal",
                "clock_khz",
                "refresh_hz",
                "flags",
            }
            or connector["status"] != "connected"
            or not route["crtc_id"]
            or any(
                not bounded(mode[name], 2**16 - 1, 1)
                for name in ("width", "height", "htotal", "vtotal")
            )
            or any(
                not bounded(mode[name], 2**32 - 1, 1)
                for name in ("framebuffer_id", "clock_khz")
            )
            or any(
                not bounded(mode[name], 2**32 - 1)
                for name in ("x", "y", "refresh_hz", "flags")
            )
            or mode["width"] > mode["htotal"]
            or mode["height"] > mode["vtotal"]
        ):
            raise RuntimeError("S21 DRM scanout mode evidence is invalid")


def _host_scanout(
    args: argparse.Namespace,
    deadline: float | None = None,
    *,
    ssh: list[str] | None = None,
) -> dict:
    if deadline is None:
        deadline = time.monotonic() + DEADLINE_NS / 1_000_000_000
    with _scanout_observer(args, ssh) as observe:
        return observe(deadline)


@contextmanager
def _scanout_observer(
    args: argparse.Namespace, ssh: list[str] | None = None
) -> Iterator[Callable[..., dict]]:
    """Keep the original QEMU pidfd, bus connection identity and console scope."""
    adapter = _display_console_module()
    command = _guest_ssh(args) if ssh is None else [*ssh, GUEST_OBSERVER]
    command[-1] += " observe-scanout"
    with adapter.DisplayConsole(args.display_bus_socket, args.qemu_pid) as console:

        def observe(
            deadline: float | None = None,
            *,
            after: Callable[[float], None] | None = None,
        ) -> dict:
            if deadline is None:
                deadline = time.monotonic() + DEADLINE_NS / 1_000_000_000
            console.require_disposable_launch(deadline)

            def trigger() -> None:
                if ssh is None or after is None:
                    raise RuntimeError("S21 DRM scanout transport changed")
                after(deadline)
                console.require_disposable_launch(deadline)

            raw = adapter.bounded_command(
                command,
                deadline,
                refusals=SCANOUT_REFUSALS,
                scanout=True,
                before_scanout=trigger if after is not None else None,
            )
            report = json.loads(raw, object_pairs_hook=_closed_pairs)
            if not isinstance(report, dict):
                raise RuntimeError(
                    "S21 DRM guest response must be a single observation"
                )
            verify_scanout(report, args.source_sha, args.boot_id)
            console.require_current(deadline)
            if time.monotonic() >= deadline:
                raise RuntimeError("S21 DRM scanout observation expired")
            return report

        yield observe


def _scanout_request(fd: int) -> bytes:
    # A guest can outlive an aborted SSH channel. Empty EOF is cancellation,
    # never permission to start an independent KMS observation.
    deadline = time.monotonic_ns() + DEADLINE_NS
    # Warm only the isolated interpreter's standard-library dependencies.
    # The fixed guest guard is still checked, loaded and run after the request.
    importlib.import_module("hashlib")
    importlib.import_module("xml.etree.ElementTree")
    request = bytearray()
    ready = select.poll()
    ready.register(fd, select.POLLIN)
    while len(request) <= 32:
        remaining = deadline - time.monotonic_ns()
        if remaining <= 0 or not ready.poll((remaining + 999_999) // 1_000_000):
            break
        chunk = os.read(fd, 33 - len(request))
        if not chunk:
            if time.monotonic_ns() < deadline and re.fullmatch(
                rb"[0-9a-f]{32}", request
            ):
                return bytes(request)
            break
        request.extend(chunk)
    raise RuntimeError("S21 DRM scanout request is invalid or late")


def _guest_scanout(fd: int) -> tuple[bytes, dict]:
    challenge = _scanout_request(fd)
    return challenge, sample(require_guest(), scanout=True)


def _emit_report(challenge: bytes, evidence: dict) -> None:
    report = json.dumps(evidence, sort_keys=True)
    if challenge:
        print(challenge.decode("ascii"))
    print(report)
    if challenge:
        # Only the one-shot observer exits here. All device handles are
        # closed. Keep normal shutdown and the host's exit-status check, but
        # spare the next step a cycle scan of the isolated interpreter.
        sys.stdout.flush()
        gc.freeze()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command")
    subcommands.add_parser(
        "observe-scanout", help="read fixed guest KMS routes and modes"
    )
    for name, help_text in (
        ("hotplug", "verify two connected heads across hotplug"),
        ("scanout", "read the independent KMS state of a disposable guest"),
    ):
        host = subcommands.add_parser(name, help=help_text)
        host.add_argument("--display-bus-socket", type=Path, required=True)
        host.add_argument("--qemu-pid", type=int, required=True)
        host.add_argument("--ssh-identity", type=Path, required=True)
        host.add_argument("--known-hosts", type=Path, required=True)
        host.add_argument("--source-sha", required=True)
        host.add_argument("--boot-id", required=True)
    arguments = parser.parse_args()
    challenge = b""
    try:
        match arguments.command:
            case "hotplug":
                evidence = _host_hotplug(arguments)
            case "scanout":
                evidence = _host_scanout(arguments)
            case None:
                evidence = sample(require_guest())
            case "observe-scanout":
                challenge, evidence = _guest_scanout(sys.stdin.fileno())
            case _:
                raise RuntimeError("S21 DRM unknown observation route")
    except RuntimeError as error:
        # These bounded diagnostic labels come from the fixed observer and
        # host adapter. Transport stderr, payloads and file paths stay private.
        label = str(error)
        if arguments.command == "observe-scanout":
            for status, reason in SCANOUT_REFUSALS.items():
                if label == reason:
                    raise SystemExit(status) from None
        if re.fullmatch(r"S21 (?:DRM|display|connector) [A-Za-z0-9 ,.-]{1,120}", label):
            raise SystemExit(label) from None
        raise SystemExit("S21 DRM observation or hotplug verification failed") from None
    except OSError as error:
        if error.errno is not None:
            raise SystemExit(
                f"S21 DRM native I/O refused with errno {error.errno}"
            ) from None
        raise SystemExit("S21 DRM native I/O refused") from None
    except (ValueError, RecursionError):
        raise SystemExit("S21 DRM observation or hotplug verification failed") from None
    _emit_report(challenge, evidence)
