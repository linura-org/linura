#!/usr/bin/env python3
"""Install exact-source S17 runtime ONLY in the disposable Arch QEMU guest.

This creates a genuine local PAM/logind Wayland session, not qualification
evidence. Production attestation, capability guards and policy are unchanged.
The existing shell-runtime cases keep their own fixture and must still pass.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import importlib.util
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import BinaryIO, Callable
from xml.etree import ElementTree


SOURCE_ROOT = Path("/opt/linura-source")
BINARY_ROOT = Path("/tmp/linura-s17-binaries")
CANDIDATE_ROOT = Path("/opt/linura-s21-candidate")
SOURCE_SHA_FILE = Path("/etc/linura-qualification/s21-source-sha")
OWNER_BUILD_HEADER = Path("/etc/linura-qualification/s21-owner-build.h")
OWNER_BUILD_SHA = Path("/etc/linura-qualification/s21-owner-build.sha256")
COMPOSITOR = Path("/usr/bin/Hyprland")
AUTHORITY = Path("/usr/lib/linura/linura-authorityd")
S21_AUTHORITY_INPUTS = Path("/opt/linura-s21-authority")
S21_AUTHORITY_MARKER = Path("/etc/linura-qualification/s21-display-qualification")
S21_AUTHORITY_MAX_BYTES = 512 * 1024 * 1024
S21_AUTHORITY_INTERFACE = "org.linura.S21Qualification1"
SEAT_SESSION = "linura-s21-seat.service"
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def command(*args: str) -> str:
    return subprocess.check_output(args, text=True, timeout=15).strip()


def install_replacement_seat(directory: Path, original: bytes) -> None:
    # Load both fixed PAM sessions before any attested service starts. A
    # manager reload during handover can discard the running ExecStart facts.
    destination = directory / SEAT_SESSION
    with destination.open("xb") as unit:
        unit.write(original)
        unit.write(
            b"\n[Service]\n"
            b"TTYPath=\n"
            b"StandardInput=null\n"
            b"TTYReset=no\n"
            b"TTYVHangup=no\n"
            b"UnsetEnvironment=AQ_NO_KMS_REQUIREMENT\n"
            b"Environment=XDG_SEAT=seat-s21 XDG_VTNR=0\n"
        )
    destination.chmod(0o644)


def run_bounded_process_group(args: list[str], *, timeout: int) -> None:
    process = subprocess.Popen(args, start_new_session=True)
    try:
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait()
        raise
    if returncode != 0:
        raise subprocess.CalledProcessError(returncode, args)


def native_owner_build_command(build_root: Path) -> list[str]:
    return [
        "cmake",
        "--build",
        str(build_root),
        "--target",
        "linura-security-owner",
        "--parallel",
        "4",
    ]


def require_disposable_guest() -> None:
    if os.geteuid() != 0:
        raise RuntimeError("S17 provisioning requires root inside the disposable VM")
    if command("systemd-detect-virt", "--vm") not in {"qemu", "kvm"}:
        raise RuntimeError("S17 provisioning refuses non-QEMU/physical/container hosts")
    if os.uname().nodename != "linura-v010-shell":
        raise RuntimeError(
            "S17 provisioning requires the dedicated qualification guest"
        )
    if "ID=arch\n" not in Path("/etc/os-release").read_text(encoding="utf-8"):
        raise RuntimeError("S17 provisioning requires the pinned Arch substrate")
    for path in (
        Path("/opt"),
        SOURCE_ROOT,
        SOURCE_ROOT / "qualification/v010/session-security",
    ):
        metadata = path.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError(
                "exact-source qualification directory is not root immutable"
            )


def load_image_module():
    spec = importlib.util.spec_from_file_location(
        "linura_image", SOURCE_ROOT / "tools/image.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("exact-source image installer is unavailable")
    image = importlib.util.module_from_spec(spec)
    # Dataclass annotation resolution requires the module to be registered while
    # its exact-source code executes under Python 3.12.
    sys.modules[spec.name] = image
    try:
        spec.loader.exec_module(image)
    except Exception:
        sys.modules.pop(spec.name, None)
        raise
    return image


def require_root_file(path: Path) -> None:
    for parent in path.parents:
        metadata = parent.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError("candidate installation parent is not root immutable")
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_nlink != 1
        or metadata.st_mode & 0o022
    ):
        raise RuntimeError("candidate installation asset is not root immutable")


def display_candidate(owner_header: Path | None = None):
    # Called only after the disposable-guest/root-immutable-source guard. Import
    # the checked repository helper; no caller-selected module or installer.
    sys.path.insert(0, str(SOURCE_ROOT))
    from tools import hyprland_display_candidate as candidate

    for name in (*candidate.FILES, candidate.MANIFEST):
        require_root_file(CANDIDATE_ROOT / name)
    require_root_file(SOURCE_SHA_FILE)
    sha = candidate.read_bounded(SOURCE_SHA_FILE, 41).decode("ascii").removesuffix("\n")
    metadata = candidate.verify(SOURCE_ROOT, CANDIDATE_ROOT, sha, owner_header)
    candidate.verify_runtime_packages(
        SOURCE_ROOT, CANDIDATE_ROOT, command("/usr/bin/pacman", "-Q")
    )
    return candidate, metadata


def install_display_candidate(owner_header: Path) -> None:
    require_disposable_guest()
    candidate, metadata = display_candidate(owner_header)
    require_root_file(COMPOSITOR)
    processes = list(Path("/proc").glob("[0-9]*/exe"))
    if len(processes) > 4096:
        raise RuntimeError("cannot bound compositor process enumeration")
    for process in processes:
        try:
            executable = process.readlink()
        except (FileNotFoundError, ProcessLookupError):
            continue
        if str(executable).removesuffix(" (deleted)") == str(COMPOSITOR):
            raise RuntimeError(
                "reference compositor must exit before candidate installation"
            )
    staged = COMPOSITOR.with_name(".linura-s21-Hyprland")
    copied = candidate.artifacts._bind_file(
        CANDIDATE_ROOT / "Hyprland", staged, max_size=candidate.FILES["Hyprland"]
    )
    expected = metadata["files"]["Hyprland"]
    if copied != (expected["sha256"], expected["size"]):
        staged.unlink()
        raise RuntimeError("compositor candidate changed during installation")
    # Retain the actual freshly configured owner identity across guest reboots.
    candidate.artifacts._bind_file(
        owner_header,
        OWNER_BUILD_HEADER,
        max_size=candidate.FILES["integration-build.h"],
    )
    OWNER_BUILD_HEADER.chmod(0o644)
    staged.chmod(0o755)
    os.replace(staged, COMPOSITOR)
    # Use the product's fixed package-time secure-entry operation; the guest
    # fixture must not invent a different loader or privilege configuration.
    secure_entry = Path("/usr/lib/linura/linura-hyprland-install-secure-entry")
    require_root_file(secure_entry)
    command(str(secure_entry))
    descriptor = os.open(COMPOSITOR.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def inspect_display_candidate(
    compositor_pid: int, report_stage: Callable[[str], None] | None = None
) -> dict:
    if report_stage is not None:
        report_stage("compositor-assets")
    require_disposable_guest()
    require_root_file(OWNER_BUILD_HEADER)
    require_root_file(COMPOSITOR)
    if report_stage is not None:
        report_stage("compositor-build-binding")
    candidate, metadata = display_candidate(OWNER_BUILD_HEADER)
    if report_stage is not None:
        report_stage("compositor-executing-image")
    process_image = Path(f"/proc/{compositor_pid}/exe")
    before = COMPOSITOR.stat()
    running = process_image.stat()
    if (running.st_dev, running.st_ino) != (before.st_dev, before.st_ino):
        raise RuntimeError(
            "native session is not executing the installed compositor candidate"
        )
    if report_stage is not None:
        report_stage("compositor-image-digest")
    observed = candidate.artifacts._bind_file(
        COMPOSITOR, max_size=candidate.FILES["Hyprland"]
    )
    expected = metadata["files"]["Hyprland"]
    if report_stage is not None:
        report_stage("compositor-image-readback")
    after = process_image.stat()
    if observed != (expected["sha256"], expected["size"]) or (
        after.st_dev,
        after.st_ino,
    ) != (before.st_dev, before.st_ino):
        raise RuntimeError(
            "executing native compositor differs from the built candidate"
        )
    return {
        "claim": "executing-exact-source-compositor-candidate",
        "source_sha": metadata["source_sha"],
        "binary_sha256": observed[0],
        "integration_source_digest": metadata["integration_source_digest"],
        "native_write_faults": metadata["native_write_faults"],
        "native_display_execution_qualified": False,
    }


def stock_observer_digest(source_sha: str) -> str:
    image = S21_AUTHORITY_INPUTS / "stock-loopback"
    binding = S21_AUTHORITY_INPUTS / "stock-loopback.txt"
    for path in (image, binding):
        require_root_file(path)
    if not re.fullmatch(r"[0-9a-f]{40}", source_sha) or not int(source_sha, 16):
        raise RuntimeError("invalid S21 observer source")
    with image.open("rb") as stream:
        payload = stream.read(1024 * 1024 + 1)
    if (
        not 0 < len(payload) <= 1024 * 1024
        or stat.S_IMODE(image.stat().st_mode) != 0o700
    ):
        raise RuntimeError("S21 observer image has an unsafe size or mode")
    digest = hashlib.sha256(payload).hexdigest()
    expected = f"LNS21LO:1\nsource_sha={source_sha}\nobserver_sha256={digest}\n"
    with binding.open("rb") as stream:
        if stream.read(257) != expected.encode("ascii"):
            raise RuntimeError("S21 observer differs from the exact-source bundle")
    return digest


def start_stock_observer(source_sha: str) -> None:
    require_disposable_guest()
    expected = stock_observer_digest(source_sha)
    subprocess.run(
        [
            "/usr/bin/setpriv",
            "--no-new-privs",
            "--bounding-set=-all,+bpf,+perfmon",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            str(S21_AUTHORITY_INPUTS / "stock-loopback"),
        ],
        env={"PATH": "/usr/bin", "LC_ALL": "C"},
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=5,
    )
    if stock_observer_digest(source_sha) != expected:
        raise RuntimeError("S21 observer image changed at launch")


def install_s21_authority(candidate, source_sha: str) -> None:
    """Use an explicitly staged qualification executable on this guest boot."""
    require_disposable_guest()
    from tools.arch_qualification_package_inputs import publish_fresh

    image = S21_AUTHORITY_INPUTS / "linura-authorityd"
    binding = S21_AUTHORITY_INPUTS / "binding.txt"
    for path in (image, binding, AUTHORITY):
        require_root_file(path)
    manifest = candidate.read_bounded(binding, 256).decode("ascii")
    match = re.fullmatch(
        r"LNS21QA:1\nsource_sha=([0-9a-f]{40})\nauthority_sha256=([0-9a-f]{64})\n",
        manifest,
    )
    if (
        match is None
        or match[1] != source_sha
        or int(match[1], 16) == 0
        or int(match[2], 16) == 0
    ):
        raise RuntimeError("S21 authority artifact is bound to another source")
    if S21_AUTHORITY_MARKER.exists() or S21_AUTHORITY_MARKER.is_symlink():
        raise RuntimeError("S21 authority marker must be fresh")
    # The kernel's procfs boot file has no regular file size.
    with BOOT_ID.open("rb") as native:
        boot = native.read(65)
    if (
        re.fullmatch(
            rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\n",
            boot,
        )
        is None
        or boot == b"00000000-0000-0000-0000-000000000000\n"
    ):
        raise RuntimeError("S21 authority installation requires a native boot identity")
    with tempfile.TemporaryDirectory(
        prefix=".linura-s21-authority-", dir=AUTHORITY.parent
    ) as directory:
        staged = Path(directory) / AUTHORITY.name
        digest, size = candidate.artifacts._bind_file(
            image, staged, max_size=S21_AUTHORITY_MAX_BYTES
        )
        if digest != match[2] or size == 0:
            raise RuntimeError("S21 authority executable digest differs")
        with staged.open("rb") as output:
            os.fchmod(output.fileno(), 0o755)
            os.fsync(output.fileno())
        state = command(
            "/usr/bin/systemctl",
            "show",
            "--property=ActiveState,MainPID",
            "linura-authorityd.service",
        ).splitlines()
        if sorted(state) != ["ActiveState=inactive", "MainPID=0"]:
            raise RuntimeError("S21 authority installation requires a stopped service")
        os.replace(staged, AUTHORITY)
        directory_fd = os.open(
            AUTHORITY.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    require_root_file(AUTHORITY)
    if candidate.artifacts._bind_file(AUTHORITY, max_size=S21_AUTHORITY_MAX_BYTES) != (
        digest,
        size,
    ):
        raise RuntimeError("S21 authority installation readback differs")
    marker = (
        f"LNS21Q:1\nsource_sha={source_sha}\nboot_id={boot.decode('ascii')}"
        f"authority_sha256={digest}\n"
    ).encode("ascii")

    def write_marker(output: BinaryIO) -> None:
        output.write(marker)
        os.fchmod(output.fileno(), 0o644)

    publish_fresh(
        S21_AUTHORITY_MARKER, 512, hashlib.sha256(marker).hexdigest(), write_marker
    )


def require_s21_authority_interface(description: str) -> None:
    unavailable = "the deployed S21 qualification authority is unavailable"
    if len(description) > 16 * 1024:
        raise RuntimeError(unavailable)
    try:
        reply = json.loads(description)
        if (
            type(reply) is not dict
            or set(reply) != {"type", "data"}
            or reply["type"] != "s"
            or type(reply["data"]) is not list
            or len(reply["data"]) != 1
            or type(reply["data"][0]) is not str
            or "<!ENTITY" in reply["data"][0]
        ):
            raise RuntimeError(unavailable)
        node = ElementTree.fromstring(reply["data"][0])
    except (ValueError, ElementTree.ParseError) as error:
        raise RuntimeError(unavailable) from error
    interfaces = node.findall(f"interface[@name='{S21_AUTHORITY_INTERFACE}']")
    if node.tag != "node" or len(interfaces) != 1:
        raise RuntimeError(unavailable)
    interface = interfaces[0]
    if any(entry.tag not in {"annotation", "method"} for entry in interface):
        raise RuntimeError(unavailable)
    expected_annotations = [
        ("org.linura.ContractId", "dbus.org.linura.S21Qualification1"),
        ("org.linura.ContractVersion", "1"),
        ("org.linura.Stability", "experimental"),
    ]
    annotations = [
        (entry.get("name"), entry.get("value"))
        for entry in interface.findall("annotation")
    ]
    methods = [
        (
            method.get("name"),
            [(arg.get("type"), arg.get("direction")) for arg in method.findall("arg")],
        )
        for method in interface.findall("method")
    ]
    expected_methods = [
        (
            "BeginKeptAdoption",
            [("s", "in"), ("s", "in"), ("a(tttt)", "in"), ("s", "out")],
        ),
        ("Step", [("s", "in"), ("s", "in"), ("s", "in"), ("s", "out"), ("s", "out")]),
    ]
    if (
        len(methods) != len(expected_methods)
        or any(method not in methods for method in expected_methods)
        or len(annotations) != len(expected_annotations)
        or any(annotation not in annotations for annotation in expected_annotations)
    ):
        raise RuntimeError(unavailable)


def wait_for_s21_authority_interface() -> None:
    # Type=dbus indicates name acquisition, which happens before the service
    # registers its objects. Make a read-only Introspect call with no implicit
    # activation, property retrieval, pager, or terminal input.
    deadline = time.monotonic() + 15
    while (remaining := deadline - time.monotonic()) > 0:
        try:
            reply = subprocess.run(
                [
                    "/usr/bin/busctl",
                    "--system",
                    "--no-pager",
                    "--auto-start=no",
                    "--json=short",
                    "--timeout=2s",
                    "call",
                    "org.linura.Authority1",
                    "/org/linura/S21Qualification1",
                    "org.freedesktop.DBus.Introspectable",
                    "Introspect",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=min(remaining, 3),
                text=True,
                check=False,
            )
        except subprocess.TimeoutExpired:
            continue
        if reply.returncode == 0:
            require_s21_authority_interface(reply.stdout)
            return
        time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
    try:
        state = command(
            "/usr/bin/systemctl",
            "show",
            "--property=ActiveState,SubState,MainPID,Result,ExecMainCode,ExecMainStatus",
            "linura-authorityd.service",
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        state = "service state unavailable"
    if len(state) > 512:
        raise RuntimeError("the deployed S21 qualification authority is unavailable")
    raise RuntimeError(f"S21 qualification authority did not register in time\n{state}")


BACKLIGHT_STAGE = Path("/opt/linura-s21-backlight")
BACKLIGHT_LIB = Path("/usr/lib/linura")
BACKLIGHT_NAMES = ("linura-backlight-worker", "linura-backlight-probe")


def release_image_digest(image: Path) -> str:
    require_root_file(image)
    if not 0 < image.stat().st_size <= 134217728:
        raise RuntimeError("release image exceeds package bound")
    with image.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def staged_backlight_digest(name: str) -> str:
    manifest = BACKLIGHT_STAGE / (name + ".sha256")
    require_root_file(manifest)
    with manifest.open("rb") as stream:
        raw = stream.read(66)
    if not re.fullmatch(rb"[0-9a-f]{64}\n", raw):
        raise RuntimeError("invalid backlight package binding")
    expected = raw[:-1].decode("ascii")
    if expected == "0" * 64 or release_image_digest(BACKLIGHT_STAGE / name) != expected:
        raise RuntimeError("backlight release image differs from runner")
    return expected


def installed_backlight_entry() -> dict[str, str]:
    digests = {}
    for name in BACKLIGHT_NAMES:
        image = BACKLIGHT_LIB / name
        expected = staged_backlight_digest(name)
        if release_image_digest(image) != expected:
            raise RuntimeError("installed backlight release differs from runner")
        metadata = image.stat()
        worker = name == "linura-backlight-worker"
        if stat.S_IMODE(metadata.st_mode) != (0o2755 if worker else 0o755) or (
            (metadata.st_gid != 0) != worker
        ):
            raise RuntimeError("unexpected installed backlight credentials")
        digests[name] = expected
    return digests


def install_backlight_entry() -> None:
    require_disposable_guest()
    hook = SOURCE_ROOT / "packaging/backlight/install-secure-entry.sh"
    helper = (
        SOURCE_ROOT / "qualification/v010/session-security/probe-backlight-login.py"
    )
    require_root_file(hook)
    require_root_file(helper)
    config = Path("/etc/linura-qualification/s17-hyprland.conf")
    require_root_file(config)
    digests = {name: staged_backlight_digest(name) for name in BACKLIGHT_NAMES}
    for name, expected in digests.items():
        dest = BACKLIGHT_LIB / name
        with (BACKLIGHT_STAGE / name).open("rb") as src, dest.open("xb") as target:
            shutil.copyfileobj(src, target)
        dest.chmod(0o755)
        if release_image_digest(dest) != expected:
            raise RuntimeError("backlight staging copy changed")
    manifest = BACKLIGHT_LIB / "linura-backlight-worker.sha256"
    with manifest.open("x", encoding="ascii") as output:
        output.write(digests["linura-backlight-worker"] + "\n")
    manifest.chmod(0o644)
    subprocess.run(
        ["/usr/bin/bash", "--noprofile", "--norc", str(hook)],
        cwd="/",
        env={"PATH": "/usr/bin"},
        stdin=subprocess.DEVNULL,
        timeout=15,
        check=True,
    )
    installed_backlight_entry()
    with config.open("a", encoding="ascii") as stream:
        stream.write(f"\nexec-once = /usr/bin/python3 -I -S {helper}\n")


STORAGE_LOGIN = "linura-storage"
STORAGE_UNIT = "linura-s17-session.service"
STORAGE_POLICY = """DevicePolicy=closed
DeviceAllow=
DeviceAllow=char-drm rw
DeviceAllow=char-input r
IPAddressDeny=any
"""
STORAGE_BUS = """<busconfig>
  <policy context="mandatory">
    <deny send_destination="org.freedesktop.UDisks2" send_type="method_call"/>
  </policy>
</busconfig>
"""
STORAGE_RULE = Path("/usr/lib/udev/rules.d/72-linura-storage-guard.rules")


def storage_boot_entries(config: str, fragment: str) -> str:
    if fragment != "usbcore.authorized_default=0 linura.storage_guard=quarantine-v1":
        raise RuntimeError("unexpected storage quarantine argument fragment")
    lines = config.splitlines()
    count = 0
    for index, line in enumerate(lines):
        fields = line.split()
        if not fields or not fields[0].startswith("linux"):
            continue
        if (
            fields[:2] != ["linux", "/boot/vmlinuz-linux"]
            or not any(field.startswith("root=UUID=") for field in fields)
            or any(
                key in line
                for key in ("usbcore.", "linura.", "--", "\\", "$", ";", "#")
            )
        ):
            raise RuntimeError("unsupported or already provisioned guest boot entry")
        lines[index] = f"{line} {fragment}"
        count += 1
    if count != 2:
        raise RuntimeError("unexpected pinned guest boot layout")
    return "\n".join(lines) + "\n"


def require_storage_snapshot() -> None:
    require_disposable_guest()
    require_root_file(SOURCE_SHA_FILE)
    marker = SOURCE_SHA_FILE.with_name("s21-storage-snapshot")
    require_root_file(marker)
    if (
        not re.fullmatch(rb"[0-9a-f]{40}\n", marker.read_bytes())
        or marker.read_bytes() != SOURCE_SHA_FILE.read_bytes()
    ):
        raise RuntimeError("dedicated storage snapshot source is unbound")


def storage_provider():
    require_storage_snapshot()
    file = SOURCE_ROOT / "qualification/v010/session-security/storage-provider.py"
    require_root_file(file)
    spec = importlib.util.spec_from_file_location("storage_provider", file)
    if not spec or not spec.loader:
        raise RuntimeError("missing guarded provider installer")
    provider = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(provider)
    return provider


FENCE = SOURCE_ROOT / "packaging/udisks2/90-linura-storage.conf"
DEVTMPFS = FENCE.with_name("91-linura-devtmpfs.conf")
SELECTOR = Path("/opt/s21-storage-observer")
FENCED_SLICES = ("-.slice", "system.slice", "user.slice")


def slice_property(unit: str, name: str) -> str:
    return command("systemctl", "show", "--property=" + name, "--value", "--", unit)


def fence_files(unit: str):
    directory = Path("/etc/systemd/system") / (unit + ".d")
    for source in (FENCE, DEVTMPFS) if unit == "-.slice" else (FENCE,):
        yield source, directory / source.name


def stage_storage_fence() -> None:
    require_storage_snapshot()
    for unit in FENCED_SLICES:
        if slice_property(unit, "DevicePolicy") != "auto" or slice_property(
            unit, "DeviceAllow"
        ):
            raise RuntimeError("storage profile requires unmodified slice policies")
        for source, target in fence_files(unit):
            require_root_file(source)
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            with target.open("xb") as output:
                output.write(source.read_bytes())
            target.chmod(0o644)
            require_root_file(target)


def require_raw_denial(device: Path) -> None:
    # Challenge an actual USB device even as privileged root. A missing
    # device, a DAC denial or the wrong node cannot count as a device ACL.
    address = (device / "dev").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"189:[0-9]{1,5}", address):
        raise RuntimeError("unexpected USB character identity")
    bus = int((device / "busnum").read_text(encoding="ascii"))
    number = int((device / "devnum").read_text(encoding="ascii"))
    if (
        not 1 <= bus <= 999
        or not 1 <= number <= 127
        or address != f"189:{(bus - 1) * 128 + number - 1}"
    ):
        raise RuntimeError("invalid USB coordinates")
    node = Path(f"/dev/bus/usb/{bus:03}/{number:03}")
    metadata = node.lstat()
    if (
        not stat.S_ISCHR(metadata.st_mode)
        or metadata.st_rdev != os.makedev(189, int(address.split(":")[1]))
        or metadata.st_uid
        or metadata.st_gid
        or stat.S_IMODE(metadata.st_mode)
    ):
        raise RuntimeError("unexpected USB device node")
    for mode in (os.O_RDONLY, os.O_WRONLY, os.O_RDWR):
        try:
            fd = os.open(node, mode | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as error:
            if error.errno != errno.EPERM:
                raise
        else:
            os.close(fd)
            raise RuntimeError("privileged raw USB access escaped confinement")
    if (device / "dev").read_text(
        encoding="ascii"
    ).strip() != address or not os.path.samestat(metadata, node.lstat()):
        raise RuntimeError("USB attachment changed during access checks")


def require_storage_fence() -> None:
    for unit in FENCED_SLICES:
        paths = []
        for source, target in fence_files(unit):
            require_root_file(source)
            require_root_file(target)
            if source.read_bytes() != target.read_bytes():
                raise RuntimeError("device policy replacement")
            paths.append(str(target))
        if (
            slice_property(unit, "DevicePolicy") != "closed"
            or paths != slice_property(unit, "DropInPaths").split()
        ):
            raise RuntimeError("device policy inactive")
    if command(
        "systemctl",
        "list-units",
        "--state=failed",
        "--plain",
        "--no-legend",
        "--no-pager",
        "systemd-vconsole-setup.service",
        "systemd-rfkill.socket",
        "proc-sys-fs-binfmt_misc.automount",
        "efi.automount",
    ):
        raise RuntimeError("device policy broke guest startup")
    # Keep the positive control and denied aliases in the very same
    # directory and process. Never open a duplicate node for device I/O.
    with tempfile.TemporaryDirectory(dir="/dev", prefix="linura-s21-") as name:
        directory = Path(name)
        os.mknod(directory / "null", stat.S_IFCHR | 0o600, os.makedev(1, 3))
        for kind, major in (
            (stat.S_IFCHR, 189),
            (stat.S_IFCHR, 21),
            (stat.S_IFBLK, 8),
            (stat.S_IFBLK, 65),
            (stat.S_IFBLK, 128),
        ):
            try:
                os.mknod(directory / "alias", kind | 0o600, os.makedev(major, 0))
            except OSError as error:
                if error.errno != errno.EPERM:
                    raise
            else:
                raise RuntimeError("privileged device alias escaped confinement")


def stage_storage_boot() -> None:
    """One-time trusted installation before any controlled hotplug or login."""
    require_storage_snapshot()
    if any(Path("/sys/bus/usb/devices").glob("[0-9]*-[1-9]*")):
        raise RuntimeError("cannot enroll a guest with connected USB devices")
    overlay = SOURCE_ROOT / "packaging/arch/archiso/airootfs"
    fragment = overlay / "usr/lib/linura/storage/quarantine.cmdline"
    grub = Path("/boot/grub/grub.cfg")
    for path in (grub, fragment):
        require_root_file(path)
    updated = storage_boot_entries(
        grub.read_text(encoding="utf-8"),
        fragment.read_text(encoding="ascii").removesuffix("\n"),
    )
    for dest in (
        STORAGE_RULE,
        Path("/etc/mkinitcpio.conf.d/72-linura-storage-guard.conf"),
    ):
        source = overlay / dest.relative_to("/")
        require_root_file(source)
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with dest.open("xb") as output:
            output.write(source.read_bytes())
        dest.chmod(0o644)
        require_root_file(dest)
    run_bounded_process_group(["/usr/bin/mkinitcpio", "-P"], timeout=600)
    listing = subprocess.check_output(
        ["/usr/bin/lsinitcpio", "/boot/initramfs-linux.img"], timeout=90, text=True
    ).splitlines()
    if listing.count(str(STORAGE_RULE.relative_to("/"))) != 1:
        raise RuntimeError("initramfs is missing the exact storage rule path")
    stage_storage_fence()
    temporary = grub.with_suffix(".linura")
    with temporary.open("x", encoding="utf-8") as output:
        output.write(updated)
        output.flush()
        os.fsync(output.fileno())
    temporary.chmod(stat.S_IMODE(grub.stat().st_mode))
    command("/usr/bin/grub-script-check", str(temporary))
    os.replace(temporary, grub)
    os.sync()


def check_storage_command_line(arguments: str) -> None:
    for key, value in (
        ("usbcore.authorized_default", "0"),
        ("linura.storage_guard", "quarantine-v1"),
    ):
        matches = [
            arg
            for arg in arguments.split()
            if arg.partition("=")[0].replace("-", "_") == key
        ]
        if matches != [f"{key}={value}"]:
            raise RuntimeError("missing or ambiguous storage boot policy")


def require_empty_storage_bus() -> None:
    if managed_attachment() is not None:
        raise RuntimeError("managed storage requires two empty root hubs")


def managed_attachment() -> Path | None:
    require_storage_snapshot()
    require_storage_fence()
    check_storage_command_line(Path("/proc/cmdline").read_text(encoding="ascii"))
    rule = (
        SOURCE_ROOT / "packaging/arch/archiso/airootfs" / STORAGE_RULE.relative_to("/")
    )
    for path in (rule, STORAGE_RULE):
        require_root_file(path)
    if rule.read_bytes() != STORAGE_RULE.read_bytes():
        raise RuntimeError("storage quarantine rule differs from source")
    if Path("/sys/module/usbcore/parameters/authorized_default").read_bytes() != b"0\n":
        raise RuntimeError("automatic USB admission is enabled")
    devices = Path("/sys/bus/usb/devices")
    hubs = list(devices.glob("usb[0-9]*"))
    expected = {name for hub in hubs for name in (hub.name, hub.name[3:] + "-0:1.0")}
    actual = {entry.name for entry in devices.iterdir()}
    extra = actual - expected
    if len(hubs) != 2 or not expected <= actual or len(extra) > 1:
        raise RuntimeError("unexpected USB device or active interface")
    controllers = {hub.resolve(strict=True).parent for hub in hubs}
    if (
        len(controllers) != 1
        or (controllers.pop() / "class").read_bytes() != b"0x0c0330\n"
    ):
        raise RuntimeError("unexpected storage controller")
    for hub in hubs:
        require_raw_denial(hub)
        for field in ("authorized_default", "interface_authorized_default"):
            if (hub / field).read_bytes() != b"0\n":
                raise RuntimeError("controller permits automatic USB admission")

    if not extra:
        return None
    device = devices / extra.pop()
    if (
        not re.fullmatch(r"[1-9][0-9]{0,2}-1", device.name)
        or device.resolve(strict=True).parent
        != (devices / ("usb" + device.name.split("-")[0])).resolve(strict=True)
        or (device / "authorized").read_bytes() != b"0\n"
        or (device / "bConfigurationValue").read_bytes()
        or (device / "bNumInterfaces").read_bytes()
    ):
        raise RuntimeError("unexpected USB configuration")
    require_raw_denial(device)
    return device


def storage_login_uid() -> int:
    import pwd

    login = pwd.getpwnam(STORAGE_LOGIN)
    admin = pwd.getpwnam("linura")
    if (
        not 1000 <= login.pw_uid < 60000
        or login.pw_uid == admin.pw_uid
        or login.pw_gid in (0, admin.pw_gid)
        or login.pw_dir != "/home/linura-storage"
        or os.getgrouplist(STORAGE_LOGIN, login.pw_gid) != [login.pw_gid]
        or command("passwd", "-S", STORAGE_LOGIN).split()[:2] != [STORAGE_LOGIN, "L"]
    ):
        raise RuntimeError("graphical storage login is not isolated from provisioning")

    # On the pinned Arch sudo, a complete privilege listing returns zero
    # even for the explicit no-rights response. A command query returns one.
    def listing(user: str, *argv: str) -> tuple[int, bytes, bytes]:
        result = subprocess.run(
            ["/usr/bin/sudo", "-n", "-l", "-U", user, *argv],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            env={"PATH": "/usr/bin", "LC_ALL": "C"},
        )
        return result.returncode, result.stdout, result.stderr

    denied = b"User linura-storage is not allowed to run sudo on linura-v010-shell.\n"
    if (
        listing(STORAGE_LOGIN) != (0, denied, b"")
        or listing(STORAGE_LOGIN, "/usr/bin/true") != (1, b"", b"")
        or listing("linura", "/usr/bin/true") != (0, b"/usr/bin/true\n", b"")
    ):
        raise RuntimeError("graphical login sudo exclusion unavailable")
    return login.pw_uid


def reload_system_bus() -> None:
    # Wait for the bus's policy reload acknowledgement before any native
    # startup RPC. An asynchronous service reload can race the new allow rule.
    subprocess.run(
        [
            "/usr/bin/dbus-send",
            "--system",
            "--print-reply",
            "--reply-timeout=5000",
            "--type=method_call",
            "--dest=org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus.ReloadConfig",
        ],
        check=True,
        timeout=10,
        stdout=subprocess.DEVNULL,
    )


def require_provider_denial(*, provider: bool) -> None:
    command("systemctl", "start", "udisks2.service")
    owner = command(
        "busctl",
        "--system",
        "call",
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "GetNameOwner",
        "s",
        "org.freedesktop.UDisks2",
    )
    if not re.fullmatch(r's ":1\.[0-9]+"', owner):
        raise RuntimeError("ambiguous UDisks2 bus owner")
    for destination in ("org.freedesktop.UDisks2", owner[3:-1]):
        result = subprocess.run(
            [
                "dbus-send",
                "--system",
                "--print-reply",
                "--reply-timeout=3000",
                f"--dest={destination}",
                "/org/freedesktop/UDisks2",
                "org.freedesktop.DBus.ObjectManager.GetManagedObjects",
            ],
            capture_output=True,
            timeout=5,
            stdin=subprocess.DEVNULL,
        )
        if (
            result.returncode != 1
            or result.stdout
            or not result.stderr.startswith(
                b"Error org.freedesktop.DBus.Error.AccessDenied:"
            )
        ):
            raise RuntimeError("unmediated UDisks2 call is not blocked")
        if provider and result.stderr != (
            b"Error org.freedesktop.DBus.Error.AccessDenied: Managed storage method unavailable\n"
        ):
            raise RuntimeError("guarded provider did not explicitly refuse the call")


def install_storage_profile() -> None:
    require_empty_storage_bus()
    # Check the receiver itself before the additional mandatory bus rule.
    # No media, login, allow rule or policy relaxation is involved.
    require_provider_denial(provider=True)
    storage_provider().attest(sys.modules[__name__])
    require_empty_storage_bus()
    fixture = (
        SOURCE_ROOT / "qualification/v010/session-security/fixtures" / STORAGE_UNIT
    )
    require_root_file(fixture)
    destination = Path("/etc/systemd/system") / STORAGE_UNIT
    with destination.open("xb") as output:
        output.write(fixture.read_bytes())
    destination.chmod(0o644)
    require_root_file(destination)
    # Trusted provisioning is complete before the first process of this
    # fresh UID. The transport account must never own the graphical seat.
    if Path("/home/linura-storage").exists():
        raise RuntimeError("storage login home already exists")
    command("/usr/bin/useradd", "-m", "-U", "-s", "/usr/bin/bash", STORAGE_LOGIN)
    install_storage_filters()


RECORD_IMAGE = "linura-storage-record"
RECORD_SOCKET = RECORD_IMAGE + ".socket"
REVIEW_SOCKET = "linura-storage-quarantine.socket"
OBSERVER_UNITS = (
    RECORD_SOCKET,
    RECORD_IMAGE + "@.service",
    REVIEW_SOCKET,
    "linura-storage-quarantine@.service",
)


def record_files(binaries: Path):
    yield binaries / SELECTOR.name, SELECTOR, 0o755
    yield binaries / RECORD_IMAGE, Path("/usr/lib/linura") / RECORD_IMAGE, 0o755
    for name in OBSERVER_UNITS:
        yield (
            SOURCE_ROOT / "packaging/udisks2" / name,
            Path("/etc/systemd/system") / name,
            0o644,
        )


def install_record_observer(binaries: Path) -> None:
    require_disposable_guest()
    require_empty_storage_bus()
    for source, target, mode in record_files(binaries):
        expected = release_image_digest(source)
        with source.open("rb") as src, target.open("xb") as dest:
            shutil.copyfileobj(src, dest)
        target.chmod(mode)
        if release_image_digest(target) != expected:
            raise RuntimeError("record observer installation changed")
    command(
        "systemd-analyze",
        "verify",
        *("/etc/systemd/system/" + name for name in OBSERVER_UNITS),
    )


def attest_record_observer() -> str:
    import pwd

    binaries = Path("/opt/linura-s21-storage-binaries")
    for source, target, mode in record_files(binaries):
        if (
            release_image_digest(source) != release_image_digest(target)
            or stat.S_IMODE(target.stat().st_mode) != mode
        ):
            raise RuntimeError("record observer replacement")
    authority = pwd.getpwnam("linura-authority")
    for unit, mode, gid in (
        (RECORD_SOCKET, 0o660, pwd.getpwnam(STORAGE_LOGIN).pw_gid),
        (REVIEW_SOCKET, 0o600, authority.pw_gid),
    ):
        node = Path("/run/" + unit.removesuffix(".socket") + ".sock").lstat()
        if (
            not stat.S_ISSOCK(node.st_mode)
            or stat.S_IMODE(node.st_mode) != mode
            or node.st_uid != authority.pw_uid
            or node.st_gid != gid
            or command("systemctl", "is-active", unit) != "active"
            or command("systemctl", "show", unit, "--property=DropInPaths", "--value")
        ):
            raise RuntimeError("untrusted storage observation socket")
    return release_image_digest(binaries / RECORD_IMAGE)


def inspect_quarantine(present: bool) -> dict:
    require_storage_snapshot()
    uid = storage_login_uid()
    # QMP acknowledges a host transition before guest enumeration completes.
    # Wait for the expected edge only. Never retry a failed attestation.
    deadline = time.monotonic() + 5
    while (
        any(
            re.fullmatch(r"[1-9][0-9]{0,2}-1", node.name)
            for node in Path("/sys/bus/usb/devices").iterdir()
        )
        != present
    ):
        if time.monotonic() >= deadline:
            raise RuntimeError("missing USB hotplug transition")
        time.sleep(0.05)
    command("udevadm", "settle", "--timeout=5")
    device = managed_attachment()
    if present != (device is not None) or any(
        p.name.startswith("sd") for p in Path("/sys/class/block").iterdir()
    ):
        raise RuntimeError("unexpected storage exposure")
    require_provider_denial(provider=False)
    provider = storage_provider().attest(sys.modules[__name__])
    record = attest_record_observer()
    selector = release_image_digest(SELECTOR)
    generation = None
    if device is not None:
        # Run the same kernel adapter as Control, under the graphical UID's
        # existing device filter. No capability, session grant or USB write.
        generation = command(
            "systemd-run",
            "--quiet",
            "--collect",
            "--wait",
            "--pipe",
            f"--slice=user-{uid}.slice",
            f"--uid={uid}",
            "--",
            str(SELECTOR),
            "--quarantine",
            device.name.split("-")[0],
        )
        # A separate client under Control's account cannot see the USB nodes.
        # It must obtain the same generation through PID 1's private socket.
        if generation != command(
            "systemd-run",
            "--quiet",
            "--collect",
            "--wait",
            "--pipe",
            "--uid=linura-authority",
            "--property=PrivateDevices=yes",
            "--property=NoNewPrivileges=yes",
            "--property=ProtectSystem=strict",
            "--property=ProtectHome=yes",
            "--property=InaccessiblePaths=/var/lib/linura-authority",
            "--property=CapabilityBoundingSet=",
            "--property=RestrictAddressFamilies=AF_UNIX",
            "--",
            str(SELECTOR),
            "--review-quarantine",
            device.name.split("-")[0],
        ):
            raise RuntimeError("private observer disagrees with graphical UID")
    if managed_attachment() != device or any(
        p.name.startswith("sd") for p in Path("/sys/class/block").iterdir()
    ):
        raise RuntimeError("storage exposure changed during observation")
    return dict(
        boot=BOOT_ID.read_text().strip(),
        provider=provider,
        record=record,
        uid=uid,
        selector=selector,
        generation=generation,
        port=device.name if device else None,
    )


def witness_storage_boot() -> None:
    """Only the signed image's PID 1 unit uses this output-only transport."""
    require_storage_snapshot()
    # PID 1 opens the guest's second virtual UART. Never share a console
    # or accept a journal line forwarded by another process.
    import pwd

    uart = Path("/dev/ttyS1").lstat()
    stdout = os.fstat(1)
    if (
        not stat.S_ISCHR(uart.st_mode)
        or uart.st_uid != 0
        or uart.st_mode & 0o007
        or uart.st_rdev != os.makedev(4, 65)
        or (uart.st_dev, uart.st_ino) != (stdout.st_dev, stdout.st_ino)
        or uart.st_gid == pwd.getpwnam(STORAGE_LOGIN).pw_gid
    ):
        raise RuntimeError("untrusted storage witness output")
    challenges = [
        arg.removeprefix("linura.challenge=")
        for arg in Path("/proc/cmdline").read_text("ascii").split()
        if arg.startswith("linura.challenge=")
    ]
    if len(challenges) != 1 or not re.fullmatch("[a-f0-9]{64}", challenges[0]):
        raise RuntimeError("missing storage boot challenge")
    source = SOURCE_SHA_FILE.read_text("ascii").strip()
    command("udevadm", "settle", "--timeout=5")
    check_storage_profile()
    for step in range(5):
        root = Path("/").stat().st_dev
        if (
            root != Path("/dev/vda").stat().st_rdev
            or Path("/sys/block/vda/ro").read_bytes() != b"1\n"
            or any(
                path.stat().st_dev != root or not os.statvfs(path).f_flag & os.ST_RDONLY
                for path in (
                    Path("/"),
                    SOURCE_ROOT,
                    STORAGE_RULE,
                    AUTHORITY,
                    SELECTOR,
                    Path("/etc/dbus-1/system.d/linura-storage.conf"),
                )
            )
        ):
            raise RuntimeError("writable or substituted storage deployment")
        installed_backlight_entry()
        report = inspect_quarantine(bool(step % 2))
        report.update(challenge=challenges[0], source=source, step=step)
        print("S21-QUARANTINE", json.dumps(report, separators=(",", ":")), flush=True)


def install_storage_filters() -> None:
    require_empty_storage_bus()
    uid = storage_login_uid()
    for path, contents in (
        (
            Path("/etc/ssh/sshd_config.d/00-linura-storage.conf"),
            "AllowUsers linura\nDenyUsers linura-storage\nAuthenticationMethods publickey\nDisableForwarding yes\n",
        ),
        (Path("/etc/dbus-1/system.d/linura-storage.conf"), STORAGE_BUS),
        (
            Path(f"/etc/systemd/system/user-{uid}.slice.d/90-storage.conf"),
            "[Slice]\n" + STORAGE_POLICY,
        ),
        (
            Path(f"/etc/systemd/system/{STORAGE_UNIT}.d/90-storage.conf"),
            f"[Service]\nUser={STORAGE_LOGIN}\n"
            + STORAGE_POLICY
            + "DeviceAllow=/dev/tty1 rw\n",
        ),
    ):
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with path.open("x", encoding="ascii") as output:
            output.write(contents)
        path.chmod(0o644)
        require_root_file(path)
    command("sshd", "-t")
    command("systemctl", "reload", "sshd.service")
    command("systemctl", "daemon-reload")
    reload_system_bus()
    check_storage_profile()


def check_storage_profile() -> int:
    require_empty_storage_bus()
    uid = storage_login_uid()
    if (
        command("systemctl", "show", "-p", "User", "--value", STORAGE_UNIT)
        != STORAGE_LOGIN
    ):
        raise RuntimeError("storage session is using the provisioning account")
    # Positive control outside the target cgroup, then the identical root
    # open beneath its slice. DAC, a missing device or a failed process
    # cannot stand in for EPERM from an effective device restriction.
    probe = """import errno, os, stat
path = '/dev/vda'
if not stat.S_ISBLK(os.stat(path).st_mode):
    raise RuntimeError('missing qualification boot device')
try:
    os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
except OSError as error:
    if error.errno != errno.EPERM:
        raise
    print('denied')
else:
    print('opened')
"""
    args = ["/usr/bin/python3", "-I", "-S", "-c", probe]
    if (
        command(*args) != "opened"
        or command(
            "systemd-run",
            "--quiet",
            "--collect",
            "--wait",
            "--pipe",
            f"--slice=user-{uid}.slice",
            *args,
        )
        != "denied"
    ):
        raise RuntimeError("storage device filter is ineffective")
    # No allow path yet. Challenge both ways of addressing the supervised
    # provider while no medium is present, including its unique bus name.
    require_provider_denial(provider=False)
    require_empty_storage_bus()
    return uid


def provision(
    *,
    s21_display: bool = False,
    backlight_absence: bool = False,
    s21_storage: bool = False,
) -> None:
    require_disposable_guest()
    if s21_storage:
        if s21_display or backlight_absence:
            raise RuntimeError("storage requires a dedicated guest")
        check_storage_profile()
    candidate, candidate_metadata = display_candidate()
    # Reuse the actual image asset graph instead of a looser qualification-only
    # runtime. Build outputs are installed afresh; never cached as substrate.
    image = load_image_module()
    binaries = Path("/opt/linura-s21-storage-binaries") if s21_storage else BINARY_ROOT
    for name in image.BINARIES:
        path = binaries / name
        if s21_storage:
            require_root_file(path)
        metadata = path.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_nlink != 1
        ):
            raise RuntimeError("exact-source release binary is untrusted")
    with tempfile.TemporaryDirectory(
        prefix="linura-s17-install-", dir="/run"
    ) as directory:
        profile = Path(directory)
        image.install_binaries(profile, binaries)
        shutil.copytree(profile / "airootfs", "/", dirs_exist_ok=True, symlinks=True)
    subprocess.run(
        ["systemd-sysusers", "/usr/lib/sysusers.d/linura-authority.conf"],
        check=True,
        timeout=15,
    )
    build_root = Path(
        tempfile.mkdtemp(
            prefix="linura-s17-native-build-",
            dir="/run" if s21_display or s21_storage else "/tmp",
        )
    )
    try:
        subprocess.run(
            [
                "cmake",
                "-S",
                str(SOURCE_ROOT / "apps/linura-shell/security-owner"),
                "-B",
                str(build_root),
                "-G",
                "Ninja",
                "-DCMAKE_BUILD_TYPE=Release",
                "-DBUILD_TESTING=OFF",
                "-DLINURA_SECURITY_OWNER_NATIVE_AUTH=ON",
            ],
            check=True,
            timeout=60,
        )
        run_bounded_process_group(
            native_owner_build_command(build_root),
            timeout=900,
        )
        install_display_candidate(build_root / "linura-display-integration-build.h")
        subprocess.run(
            ["cmake", "--install", str(build_root), "--prefix", "/usr"],
            check=True,
            timeout=30,
        )
        if s21_display:
            from tools.arch_qualification_package_inputs import publish_fresh

            built = build_root / "linura-security-owner"
            require_root_file(built)
            digest, _ = candidate.artifacts._bind_file(built, max_size=64 * 1024 * 1024)
            publish_fresh(
                OWNER_BUILD_SHA,
                65,
                None,
                lambda output: output.write((digest + "\n").encode("ascii")),
            )
        # Read-only AT-SPI qualification client. It is not part of the product
        # image asset graph and receives no credentials or authority handles.
        probe_build = build_root / "native-probes"
        subprocess.run(
            [
                "cmake",
                "-S",
                str(SOURCE_ROOT / "qualification/v010/session-security"),
                "-B",
                str(probe_build),
                "-G",
                "Ninja",
                "-DCMAKE_BUILD_TYPE=Release",
                "-DBUILD_TESTING=ON",
                "-DLINURA_DISPLAY_OWNER_ADMISSION_PROBE=ON",
            ],
            check=True,
            timeout=60,
        )
        run_bounded_process_group(
            ["cmake", "--build", str(probe_build), "--parallel", "2"],
            timeout=120,
        )
        run_bounded_process_group(
            ["ctest", "--test-dir", str(probe_build), "--output-on-failure"],
            timeout=30,
        )
        probe_destination = Path(
            "/usr/lib/linura/qualification/linura-s17-assistive-probe"
        )
        probe_destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        shutil.copyfile(probe_build / "linura-s17-assistive-probe", probe_destination)
        probe_destination.chmod(0o755)
        loader_canary = probe_destination.parent / "liblinura-s21-loader-canary.so"
        shutil.copyfile(probe_build / loader_canary.name, loader_canary)
        loader_canary.chmod(0o644)
        egl_probe = probe_destination.parent / "linura-s21-egl-loader-probe"
        shutil.copyfile(probe_build / egl_probe.name, egl_probe)
        egl_probe.chmod(0o755)
        egl_vendor = probe_destination.parent / "linura-s21-egl-vendor.json"
        egl_vendor.write_text(
            json.dumps(
                {
                    "file_format_version": "1.0.0",
                    "ICD": {"library_path": str(loader_canary)},
                }
            )
            + "\n",
            encoding="ascii",
        )
        egl_vendor.chmod(0o644)
        admission_destination = (
            probe_destination.parent / "linura-s21-owner-admission-probe"
        )
        shutil.copyfile(probe_build / admission_destination.name, admission_destination)
        admission_destination.chmod(0o755)
    finally:
        shutil.rmtree(build_root)
    # Deliberate guest package-install boundary, AFTER final root ownership.
    # No host or component builder ever executes this helper.
    subprocess.run(
        ["/usr/lib/linura/linura-security-owner-install-capability"],
        check=True,
        timeout=15,
    )
    fixtures = SOURCE_ROOT / "qualification/v010/session-security/fixtures"
    for name, destination in (
        (
            "linura-s17-session.service",
            Path("/etc/systemd/system/linura-s17-session.service"),
        ),
        ("linura-s17-qualification.pam", Path("/etc/pam.d/linura-s17-qualification")),
        ("s17-hyprland.conf", Path("/etc/linura-qualification/s17-hyprland.conf")),
    ):
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(fixtures / name, destination)
        destination.chmod(0o644)
    if s21_display:
        install_replacement_seat(
            Path("/etc/systemd/system"),
            (fixtures / "linura-s17-session.service").read_bytes(),
        )
    elif backlight_absence or s21_storage:
        install_backlight_entry()
    if s21_storage:
        install_record_observer(binaries)

    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=15)
    reload_system_bus()
    subprocess.run(["systemctl", "restart", "polkit.service"], check=True, timeout=15)
    if s21_storage:
        command("systemctl", "start", RECORD_SOCKET, REVIEW_SOCKET)
        attest_record_observer()
        check_storage_profile()
    if s21_display:
        try:
            start_stock_observer(candidate_metadata["source_sha"])
        except (RuntimeError, OSError, subprocess.SubprocessError):
            print(
                "S21 stock continuity observer unavailable", file=sys.stderr, flush=True
            )
            raise
        print("S21 stock continuity observer ready", file=sys.stderr, flush=True)
        install_s21_authority(candidate, candidate_metadata["source_sha"])
    subprocess.run(
        ["systemctl", "start", "linura-authorityd.service"], check=True, timeout=30
    )
    if s21_display:
        # The actual supervised process must expose the closed guest interface
        # after checking its own executing image and boot. Introspection is a
        # readiness assertion and cannot establish a display effect.
        wait_for_s21_authority_interface()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--witness-storage-boot", action="store_true")
    mode.add_argument("--review-storage-attachment", action="store_true")
    mode.add_argument("--check-storage-empty", action="store_true")
    mode.add_argument("--prepare-storage-login", action="store_true")
    mode.add_argument("--stage-storage-provider", action="store_true")
    mode.add_argument("--stage-storage-boot", action="store_true")
    mode.add_argument("--s21-storage", action="store_true")
    mode.add_argument("--backlight-absence", action="store_true")
    mode.add_argument(
        "--s21-display",
        action="store_true",
        help="use the staged exact-source S21 authority in this disposable guest",
    )
    arguments = parser.parse_args()
    options = vars(arguments)
    if options.pop("witness_storage_boot"):
        witness_storage_boot()
        return
    review = options.pop("review_storage_attachment")
    if options.pop("check_storage_empty") or review:
        print(json.dumps(inspect_quarantine(review)))
        return
    if options.pop("stage_storage_provider"):
        storage_provider().install(sys.modules[__name__])
        return
    if options.pop("stage_storage_boot"):
        stage_storage_boot()
        return
    if options.pop("prepare_storage_login"):
        install_storage_profile()
        return
    provision(**options)


if __name__ == "__main__":
    main()
