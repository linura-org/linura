#!/usr/bin/env python3
"""Bootstrap a separate KVM storage snapshot. No USB release or Level A claim."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from tools import arch_qualification_package_inputs as inputs  # noqa: E402
from tools import hyprland_display_candidate as compositor, image  # noqa: E402

FIXTURES = Path("qualification/v010/session-security")
GUEST = Path("/opt/linura-source") / FIXTURES
INSTALLER = "/usr/local/libexec/linura-s21-stage.py"
PROVISION = f"/usr/bin/python3 -I -S {GUEST}/provision-native-session.py"
CHECK = f"/usr/bin/python3 -I -S {GUEST}/check-native-session.py --s21-storage"
STAGE = f"/usr/bin/python3 -I -S {INSTALLER} --storage"
GUARD = f"{PROVISION} --stage-storage-provider"
BOOT = f"{PROVISION} --stage-storage-boot"
# A synchronous reboot can close the pinned SSH transport before sshd
# returns the command status. Require acknowledgement of this one fixed
# timer, then separately prove the boot transition within ready's budget.
REBOOT = (
    "/usr/bin/systemd-run --quiet --unit linura-s21-storage-reboot "
    "--on-active 5s /usr/bin/systemctl reboot"
)
PREPARE = f"{PROVISION} --prepare-storage-login"
SESSION = f"{PROVISION} --s21-storage"
REVIEW = f"{PROVISION} --review-storage-attachment"
EMPTY = f"{PROVISION} --check-storage-empty"
SELECTOR = "s21-storage-observer"
RECORD_IMAGE = "linura-storage-record"
WORKER_IMAGES = ("linura-backlight-worker", "linura-backlight-probe")


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def worker_images(release: Path, manifest: Path) -> dict[str, str]:
    # Bind to the exact pair already exercised in the inherited session lane.
    images = {}
    for name in WORKER_IMAGES:
        entry = release / name
        if (
            entry.is_symlink()
            or not entry.is_file()
            or not os.access(entry, os.X_OK)
            or not 0 < entry.stat().st_size <= 134217728
        ):
            raise RuntimeError("unavailable original-session executable")
        images[name] = sha256(entry)
    expected = "".join(f"{digest}  {name}\n" for name, digest in images.items()).encode(
        "ascii"
    )
    if (
        manifest.is_symlink()
        or not manifest.is_file()
        or manifest.stat().st_size != len(expected)
        or manifest.read_bytes() != expected
    ):
        raise RuntimeError(
            "original-session binaries changed since login qualification"
        )
    return images


def bundle(
    path: Path, source: str, candidate: Path, release: Path, images: dict[str, str]
) -> str:
    compositor.verify(ROOT, candidate, source)
    subprocess.run(
        ["git", "archive", "--format=tar", "--prefix=source/", "-o", str(path), source],
        check=True,
        timeout=60,
    )
    spec = importlib.util.spec_from_file_location(
        "storage_provider", ROOT / FIXTURES / "storage-provider.py"
    )
    if not spec or not spec.loader:
        raise RuntimeError("guarded provider inputs unavailable")
    provider = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(provider)
    names = provider.acquire(path.parent, inputs)
    with tarfile.open(path, "a", dereference=True) as archive:
        for directory, names, prefix in (
            (candidate, (*compositor.FILES, compositor.MANIFEST), "candidate"),
            (release, (*image.BINARIES, RECORD_IMAGE), "release"),
            (release / "examples", (SELECTOR,), "release"),
            (release, WORKER_IMAGES, "worker"),
            (path.parent, names, "provider"),
        ):
            for name in names:
                file = directory / name
                if file.is_symlink() or not file.is_file() or file.stat().st_size == 0:
                    raise RuntimeError("unavailable exact-source storage input")
                archive.add(file, arcname=f"{prefix}/{name}", recursive=False)
        for name in WORKER_IMAGES:
            data = (images[name] + "\n").encode("ascii")
            member = tarfile.TarInfo(f"worker/{name}.sha256")
            member.mode = 0o600
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    if path.stat().st_size > 512 * 1024**2:
        raise RuntimeError("storage bundle exceeds the guest staging bound")
    return sha256(path)


def seed(work: Path, disk: Path, source: str, digest: str, mac: str) -> None:
    for name in ("host", "login"):
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / name)],
            check=True,
            timeout=10,
        )
    (work / "known-hosts").write_text(
        "[127.0.0.1]:2223 " + (work / "host.pub").read_text()
    )

    def pinned(path: str, content: bytes) -> dict:
        return dict(
            path=path,
            owner="root:root",
            permissions="0600",
            encoding="b64",
            content=base64.b64encode(content).decode("ascii"),
        )

    entries = [
        pinned(INSTALLER, (ROOT / FIXTURES / "stage-s21-layout.py").read_bytes())
    ]
    for name, value in (
        ("s21-source-sha", source),
        ("s21-storage-snapshot", source),
        ("s21-stage-sha256", digest),
    ):
        entries.append(
            pinned("/etc/linura-qualification/" + name, (value + "\n").encode("ascii"))
        )
    login = dict(
        name="linura",
        lock_passwd=True,
        shell="/bin/bash",
        ssh_authorized_keys=[(work / "login.pub").read_text().strip()],
        sudo=[
            "ALL=(root) NOPASSWD: " + command
            for command in (
                STAGE,
                GUARD,
                BOOT,
                PREPARE,
                SESSION,
                CHECK,
                REVIEW,
                EMPTY,
                REBOOT,
                "/usr/bin/true",
            )
        ],
    )
    data = dict(
        users=[login],
        ssh_pwauth=False,
        disable_root=True,
        write_files=entries,
        ssh_deletekeys=True,
        ssh_publish_hostkeys=dict(enabled=False),
        ssh_keys=dict(
            ed25519_private=(work / "host").read_text(),
            ed25519_public=(work / "host.pub").read_text(),
        ),
    )
    (work / "user-data").write_text("#cloud-config\n" + json.dumps(data) + "\n")
    (work / "meta-data").write_text(
        f"instance-id: linura-s21-storage-{source}\nlocal-hostname: linura-v010-shell\n"
    )
    (work / "network").write_text(
        f'version: 2\nrenderer: networkd\nethernets:\n  qualification:\n    match:\n      macaddress: "{mac}"\n    set-name: eth0\n    dhcp4: true\n'
    )
    subprocess.run(
        [
            "cloud-localds",
            "--network-config=network",
            str(disk),
            "user-data",
            "meta-data",
        ],
        cwd=work,
        check=True,
        timeout=20,
    )


def attachment_sequence(
    guest: subprocess.Popen, ssh: list[str], qmp: Path, expected: dict
) -> None:
    spec = importlib.util.spec_from_file_location(
        "native_input", ROOT / FIXTURES / "native_input.py"
    )
    if not spec or not spec.loader:
        raise RuntimeError("storage QMP transport unavailable")
    controller = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(controller)

    def observe(present: bool) -> dict:
        action = REVIEW if present else EMPTY
        return json.loads(
            subprocess.check_output(
                [*ssh, "sudo -n " + action], stdin=subprocess.DEVNULL, timeout=30
            ),
            object_pairs_hook=controller.unique_object,
        )

    with controller.NativeInput(qmp, expected_pid=guest.pid) as transport:
        controller.exercise_quarantine(transport, guest, expected, observe)


def bootstrap(
    work: Path,
    guest: subprocess.Popen,
    images: dict[str, str],
    record_digest: str,
    qmp: Path,
    selector: str,
) -> None:
    ssh = [
        "/usr/bin/ssh",
        "-F",
        "/dev/null",
        "-i",
        str(work / "login"),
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
        f"UserKnownHostsFile={work}/known-hosts",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "ConnectTimeout=3",
        "linura@127.0.0.1",
    ]

    def ready(previous: bytes = b"") -> bytes:
        deadline = time.monotonic() + 300
        while guest.poll() is None and time.monotonic() < deadline:
            try:
                current = subprocess.check_output(
                    [*ssh, "cat /proc/sys/kernel/random/boot_id"],
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    timeout=5,
                ).strip()
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                current = b""
            if (
                re.fullmatch(rb"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", current)
                and current != previous
            ):
                subprocess.run(
                    [
                        *ssh,
                        'cloud-init status --wait && test "$(systemd-detect-virt --vm)" = kvm',
                    ],
                    check=True,
                    timeout=180,
                    stdout=subprocess.DEVNULL,
                )
                return current
            time.sleep(1)
        raise RuntimeError("storage guest did not reach authenticated KVM readiness")

    first = ready()
    with (work / "bundle.tar").open("rb") as archive:
        subprocess.run(
            [*ssh, "sudo -n " + STAGE], stdin=archive, check=True, timeout=180
        )
    subprocess.run([*ssh, "sudo -n " + GUARD], check=True, timeout=1100)
    subprocess.run([*ssh, "sudo -n " + BOOT], check=True, timeout=700)
    subprocess.run([*ssh, "sudo -n " + REBOOT], check=True, timeout=30)
    second = ready(first)
    subprocess.run([*ssh, "sudo -n " + PREPARE], check=True, timeout=60)
    subprocess.run([*ssh, "sudo -n " + SESSION], check=True, timeout=1100)
    report = json.loads(
        subprocess.check_output([*ssh, "sudo -n " + CHECK], timeout=100)
    )
    profile = report["storage_bootstrap"]
    worker = report.get("backlight_absence")
    if (
        not isinstance(worker, dict)
        or worker.get("claim") != "original-login-empty-inventory-only"
        or worker.get("images") != images
        or worker.get("brightness_qualified") is not False
        or any(
            worker.get(key) is not True
            for key in (
                "outside_login_refused",
                "foreign_peer_refused",
                "unsafe_entry_refused",
                "worker_exit_refused",
                "polkit_challenge_required",
                "single_use_inventory",
            )
        )
        or any(
            type(worker.get(key)) is not int or not 1 < worker[key] < 2**31
            for key in ("authority_pid", "replacement_pid")
        )
        or any(
            not isinstance(worker.get(key), str)
            or not re.fullmatch(r"[a-f0-9]{32}", worker[key])
            or not int(worker[key], 16)
            for key in ("authority_invocation", "replacement_invocation")
        )
        or worker.get("authority_pid") == worker.get("replacement_pid")
        or worker.get("authority_invocation") == worker.get("replacement_invocation")
        or not re.fullmatch(r"[a-f0-9]{64}", record_digest)
        or record_digest == "0" * 64
        or profile["record_observer_sha256"] != record_digest
        or profile["provider_calls_denied"] is not True
        or not re.fullmatch(r"[a-f0-9]{64}", profile["provider_sha256"])
        or profile["provider_sha256"] == "0" * 64
        or profile["admission_qualified"] is not False
        or report["session"]["User"] != str(profile["graphical_uid"])
        or report["session"]["Active"] != "yes"
        or report["claim"] != "native-session-bootstrap-only"
        or report["release_support_promotion"] is not False
        or guest.poll() is not None
        or subprocess.check_output(
            [*ssh, "cat /proc/sys/kernel/random/boot_id"], timeout=5
        ).strip()
        != second
    ):
        raise RuntimeError("storage bootstrap lost the protected login")
    attachment_sequence(
        guest,
        ssh,
        qmp,
        dict(
            boot=second.decode("ascii"),
            provider=profile["provider_sha256"],
            uid=profile["graphical_uid"],
            record=record_digest,
            selector=selector,
        ),
    )
    print("Installed record observer SHA-256", record_digest)
    print("Confined provider binary SHA-256", profile["provider_sha256"])
    print(
        "Original-session worker verified across Control restart",
        images[WORKER_IMAGES[0]],
    )


def main() -> None:
    os.umask(0o077)
    source = os.environ["SOURCE_SHA"]
    mac = os.environ["QUALIFICATION_NIC_MAC"]
    if (
        not re.fullmatch("[0-9a-f]{40}", source)
        or not re.fullmatch("(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac)
        or Path.cwd() != ROOT
        or subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        != source
        or subprocess.check_output(
            ["git", "status", "--porcelain", "--untracked-files=normal"]
        )
    ):
        raise RuntimeError("managed storage requires the exact clean checkout")
    vm, scratch = Path(os.environ["LINURA_VM_DIR"]), Path(os.environ["LINURA_WORK_DIR"])
    for role, directory in (("vm", vm), ("temporary", scratch)):
        subprocess.run(
            [
                "python3",
                "tools/development_storage.py",
                "--environment",
                "arch-hyprland-runtime",
                "check",
                "--role",
                role,
                "--path",
                str(directory),
            ],
            check=True,
            timeout=15,
            stdout=subprocess.DEVNULL,
        )
    prepared = vm / "arch-v010-shell-prepared.qcow2"
    expected = os.environ["PREPARED_IMAGE_SHA256"]
    if (
        prepared.is_symlink()
        or str(prepared) != os.environ["PREPARED_IMAGE"]
        or sha256(prepared) != expected
    ):
        raise RuntimeError("storage substrate differs from verified input")
    with (
        tempfile.TemporaryDirectory(dir=scratch) as work_dir,
        tempfile.TemporaryDirectory(dir=vm) as disks,
        tempfile.TemporaryDirectory(
            dir="/tmp", prefix="linura-s21-storage-"
        ) as transport,
    ):
        work = Path(work_dir)
        release = (
            Path(os.environ["LINURA_CARGO_TARGET"]) / "x86_64-unknown-linux-gnu/release"
        )
        images = worker_images(
            release, Path(os.environ["ARTIFACT_DIR"]) / "s21-backlight-images.sha256"
        )
        record_digest = sha256(release / RECORD_IMAGE)
        selector = sha256(release / "examples" / SELECTOR)
        manifest = Path(os.environ["ARTIFACT_DIR"]) / (SELECTOR + ".sha256")
        if (
            manifest.is_symlink()
            or manifest.read_bytes() != f"{selector}  {SELECTOR}\n".encode("ascii")
        ):
            raise RuntimeError("storage observer changed since inventory qualification")
        qmp = Path(transport) / "qmp.sock"
        digest = bundle(
            work / "bundle.tar", source, scratch / "s21-candidate", release, images
        )
        disk = Path(disks) / "seed.img"
        seed(work, disk, source, digest, mac)
        with subprocess.Popen(
            [
                "bash",
                "qualification/v010/shell-runtime/start-vm.sh",
                "--managed-storage",
                "--acceleration",
                "kvm",
                "--image",
                str(prepared),
                "--seed",
                str(disk),
                "--nic-mac",
                mac,
                "--qmp-socket",
                str(qmp),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        ) as guest:
            try:
                bootstrap(work, guest, images, record_digest, qmp, selector)
            finally:
                guest.terminate()
                try:
                    guest.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    guest.kill()
                    guest.wait()
    if sha256(prepared) != expected:
        raise RuntimeError("managed storage changed the prepared substrate")
    print(
        f"Storage KVM bootstrap passed for {source} with bundle {digest}. USB admission remains disabled."
    )


if __name__ == "__main__":
    main()
