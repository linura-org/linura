"""Sample kernel connector identity and connection status in the S21 guest."""

from __future__ import annotations

import argparse
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
from typing import Callable

SOURCE = Path("/opt/linura-source/qualification/v010/session-security")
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
# Linux x86-64 DRM_IOWR ioctl for drm_mode_get_connector. All input pointers
# and counts are zero, requesting detection without allocating mode arrays.
GET_CONNECTOR = 0xC05064A7
CONNECTOR_FIELDS = struct.Struct("=4I")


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


def sample(source_sha: str) -> dict:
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
    # cached sysfs status. Query the actual connector through the kernel first,
    # then require stable identity, status and event sequence in readback.
    device, rows = connector_rows(detect=True)
    sequence = number(read_field(UEVENT, 24), 2**64 - 1)
    if (
        connector_rows() != (device, rows)
        or number(read_field(UEVENT, 24), 2**64 - 1) != sequence
        or read_field(BOOT, 64) != boot
    ):
        raise RuntimeError("S21 DRM changed during connector observation")
    ended_wall = time.time_ns()
    ended_boot = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    if not (
        0 <= ended_wall - started_wall < DEADLINE_NS
        and 0 <= ended_boot - started_boot < DEADLINE_NS
    ):
        raise RuntimeError("S21 DRM connector observation expired")
    return dict(
        schema_version=1,
        claim="kernel-connector-connection-only",
        source_sha=source_sha,
        boot_id=boot.decode("ascii").rstrip(),
        uevent_sequence=sequence,
        sampled_unix_ns=started_wall,
        sampled_boot_ns=started_boot,
        drm_device=device,
        connectors=rows,
    )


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


def _host_hotplug(args: argparse.Namespace) -> dict:
    adapter = _display_console_module()
    ssh = [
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
        "sudo -n /usr/bin/python3 -I -S "
        "/opt/linura-source/qualification/v010/session-security/s21_drm_connectors.py",
    ]
    with adapter.DisplayConsole(args.display_bus_socket, args.qemu_pid) as console:
        console.require_disposable_launch(time.monotonic() + 2)

        def observe(deadline: float) -> dict:
            console.require_current(deadline)
            raw = adapter.bounded_command(ssh, deadline)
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

        return run_hotplug(
            console.change,
            observe,
            source_sha=args.source_sha,
            boot_id=args.boot_id,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command")
    hotplug = subcommands.add_parser(
        "hotplug", help="verify two connected heads across hotplug"
    )
    hotplug.add_argument("--display-bus-socket", type=Path, required=True)
    hotplug.add_argument("--qemu-pid", type=int, required=True)
    hotplug.add_argument("--ssh-identity", type=Path, required=True)
    hotplug.add_argument("--known-hosts", type=Path, required=True)
    hotplug.add_argument("--source-sha", required=True)
    hotplug.add_argument("--boot-id", required=True)
    arguments = parser.parse_args()
    try:
        evidence = (
            sample(require_guest())
            if arguments.command is None
            else _host_hotplug(arguments)
        )
    except RuntimeError as error:
        # These bounded diagnostic labels come from the fixed observer and
        # host adapter. Transport stderr, payloads and file paths stay private.
        label = str(error)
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
    print(json.dumps(evidence, sort_keys=True))
