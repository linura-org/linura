#!/usr/bin/env python3
"""Install exact-source S17 runtime ONLY in the disposable Arch QEMU guest.

This creates a genuine local PAM/logind Wayland session, not qualification
evidence. Production attestation, capability guards and policy are unchanged.
The existing shell-runtime cases keep their own fixture and must still pass.
"""

from __future__ import annotations

import argparse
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


def backlight_digest(image: Path) -> str:
    require_root_file(image)
    if not 0 < image.stat().st_size <= 134217728:
        raise RuntimeError("backlight image exceeds package bound")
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
    if expected == "0" * 64 or backlight_digest(BACKLIGHT_STAGE / name) != expected:
        raise RuntimeError("backlight release image differs from runner")
    return expected


def installed_backlight_entry() -> dict[str, str]:
    digests = {}
    for name in BACKLIGHT_NAMES:
        image = BACKLIGHT_LIB / name
        expected = staged_backlight_digest(name)
        if backlight_digest(image) != expected:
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
        if backlight_digest(dest) != expected:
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


def provision(*, s21_display: bool = False, backlight_absence: bool = False) -> None:
    require_disposable_guest()
    candidate, candidate_metadata = display_candidate()
    # Reuse the actual image asset graph instead of a looser qualification-only
    # runtime. Build outputs are installed afresh; never cached as substrate.
    image = load_image_module()
    for name in image.BINARIES:
        path = BINARY_ROOT / name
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
        image.install_binaries(profile, BINARY_ROOT)
        shutil.copytree(profile / "airootfs", "/", dirs_exist_ok=True, symlinks=True)
    subprocess.run(
        ["systemd-sysusers", "/usr/lib/sysusers.d/linura-authority.conf"],
        check=True,
        timeout=15,
    )
    build_root = Path(
        tempfile.mkdtemp(
            prefix="linura-s17-native-build-", dir="/run" if s21_display else "/tmp"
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
    elif backlight_absence:
        install_backlight_entry()
    subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=15)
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
    subprocess.run(["systemctl", "restart", "polkit.service"], check=True, timeout=15)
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
    mode.add_argument("--backlight-absence", action="store_true")
    mode.add_argument(
        "--s21-display",
        action="store_true",
        help="use the staged exact-source S21 authority in this disposable guest",
    )
    arguments = parser.parse_args()
    provision(**vars(arguments))


if __name__ == "__main__":
    main()
