#!/usr/bin/env python3
"""Exercise real S17 first-login bootstrap, NOT complete security qualification."""

from __future__ import annotations

import argparse
import errno
import fcntl
import importlib.util
import hashlib
import json
import mmap
import os
from pathlib import Path
import pwd
import re
import socket
import signal
import stat
import struct
import subprocess
import time


ROOT = Path(__file__).resolve().parent
SLEEP_GATE_ASSETS = (
    (
        "packaging/systemd/system/systemd-suspend.service.d/50-linura-protective-lock.conf",
        "usr/lib/systemd/system/systemd-suspend.service.d/50-linura-protective-lock.conf",
    ),
    (
        "packaging/systemd/sleep.conf.d/50-linura-qualified-sleep.conf",
        "usr/lib/systemd/sleep.conf.d/50-linura-qualified-sleep.conf",
    ),
    (
        "packaging/dbus-1/system.d/org.linura.Authority1.conf",
        "usr/share/dbus-1/system.d/org.linura.Authority1.conf",
    ),
    (
        "interfaces/dbus/org.linura.SleepGate1.xml",
        "usr/share/dbus-1/interfaces/org.linura.SleepGate1.xml",
    ),
)


def bounded_asset(path: Path) -> bytes:
    # A missing/mutable/link-substituted installation is not deployment evidence.
    for parent in reversed(path.parents):
        metadata = parent.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError("native sleep asset ancestor is not root immutable")
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_nlink != 1
        or metadata.st_mode & 0o022
        or metadata.st_size > 65536
    ):
        raise RuntimeError("native sleep asset is not a bounded root immutable file")
    with path.open("rb") as source:
        data = source.read(65537)
    if len(data) > 65536 or len(data) != metadata.st_size:
        raise RuntimeError("native sleep asset changed or exceeds its bound")
    return data


def inspect_sleep_gate_assets() -> dict[str, str]:
    # Called only AFTER the disposable-guest guard. This asserts actual installed
    # bytes, never PAM, lock coverage, enforcement or successful suspend/resume.
    source_root = Path("/opt/linura-source")
    installed_root = Path("/")
    digests: dict[str, str] = {}
    for source, installed in SLEEP_GATE_ASSETS:
        expected = bounded_asset(source_root / source)
        actual = bounded_asset(installed_root / installed)
        if actual != expected:
            raise RuntimeError(
                "native sleep gate installation differs from exact source"
            )
        digests[installed] = hashlib.sha256(actual).hexdigest()
    return digests


def command(*args: str) -> str:
    result = subprocess.check_output(args, text=True, timeout=10)
    if len(result.encode("utf-8")) > 65536:
        raise RuntimeError("native qualification reply exceeds its bound")
    return result.strip()


def properties(*args: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in command(*args).splitlines():
        key, delimiter, value = line.partition("=")
        if not delimiter or not key or key in values:
            raise RuntimeError("native qualification properties are malformed")
        values[key] = value
    return values


def validate_native_compositor_entry(
    status: dict[str, str],
    auxiliary: bytes,
    uid: int,
    gid: int,
    group_drop_policy: bytes,
) -> None:
    if group_drop_policy not in {b"0\n", b"2\n"}:
        raise RuntimeError(
            "native compositor group-drop kernel policy is unsafe or unknown"
        )
    if (
        status.get("Uid", "").split() != [str(uid)] * 4
        or status.get("Gid", "").split() != [str(gid)] * 4
        or status.get("TracerPid") != "0"
        or status.get("NoNewPrivs") != "0"
        or any(
            status.get(name) != "0000000000000000"
            for name in ("CapInh", "CapPrm", "CapEff", "CapAmb")
        )
    ):
        raise RuntimeError(
            "native compositor retained credentials or changed application privilege semantics"
        )
    if not auxiliary or len(auxiliary) > 1024 or len(auxiliary) % 16:
        raise RuntimeError("native compositor secure execution vector is unavailable")
    pairs = list(struct.iter_unpack("<QQ", auxiliary))
    if (
        len({key for key, _ in pairs}) != len(pairs)
        or pairs[-1] != (0, 0)
        or any(key == 0 for key, _ in pairs[:-1])
        or (23, 1) not in pairs
    ):
        raise RuntimeError("native compositor did not enter the secure loader")


def inspect_native_compositor_entry(
    pid: int, uid: int, account: str = "linura"
) -> dict[str, bool]:
    status = properties_from_proc(Path(f"/proc/{pid}/status"))
    with Path(f"/proc/{pid}/auxv").open("rb") as source:
        auxiliary = source.read(1025)
    gid = int(command("/usr/bin/id", "-g", account))
    with Path("/proc/sys/fs/suid_dumpable").open("rb") as source:
        group_drop_policy = source.read(3)
    validate_native_compositor_entry(status, auxiliary, uid, gid, group_drop_policy)
    return {
        "kernel_secure_exec": True,
        "safe_group_drop_policy": True,
        "login_group_restored": True,
        "capabilities_dropped": True,
        "application_privilege_semantics_preserved": True,
    }


def validate_display_discovery(
    text: str, lock: str, topology_prefix: str, now_ms: int
) -> None:
    """Check the actual typed client report, never assert effect/coverage proof."""
    if len(text.encode("utf-8")) > 65536:
        raise RuntimeError("native display discovery exceeds its report bound")
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, delimiter, value = line.partition("=")
        if not delimiter or key in fields:
            raise RuntimeError("native display discovery is malformed or duplicated")
        fields[key] = value
    base = {
        "lock_resource",
        "layout",
        "observed_at_unix_ms",
        "valid_for_ms",
        "execution_authority",
    }
    if (
        fields.get("lock_resource") != lock
        or fields.get("execution_authority") != "none"
        or not fields.get("layout", "").startswith(topology_prefix)
    ):
        raise RuntimeError("native display discovery does not bind the real login")
    for key in ("observed_at_unix_ms", "valid_for_ms"):
        if re.fullmatch(r"[1-9][0-9]{0,18}", fields.get(key, "")) is None:
            raise RuntimeError(
                "native display discovery original freshness is malformed"
            )
    sampled = int(fields["observed_at_unix_ms"])
    validity = int(fields["valid_for_ms"])
    if not 0 <= now_ms - sampled < validity <= 2000:
        raise RuntimeError("native display discovery is stale or future")
    count, remainder = divmod(len(fields) - len(base), 5)
    if remainder or not 1 <= count <= 16:
        raise RuntimeError("native display discovery inventory is incomplete")
    expected = base | {
        f"output.{index}.{key}"
        for index in range(count)
        for key in ("handle", "generation", "can_disable", "powered", "modes")
    }
    if set(fields) != expected:
        raise RuntimeError("native display discovery inventory is incomplete")
    for index in range(count):
        if (
            not fields[f"output.{index}.modes"]
            or fields[f"output.{index}.can_disable"] not in {"true", "false"}
            or fields[f"output.{index}.powered"] not in {"true", "false"}
        ):
            raise RuntimeError("native display discovery capabilities are missing")


def validate_session(facts: dict[str, str], uid: int, leader: int) -> None:
    required = {
        "User": str(uid),
        "Leader": str(leader),
        "Type": "wayland",
        "Class": "user",
        "State": "active",
        "Active": "yes",
        "Remote": "no",
        "Seat": "seat0",
        "VTNr": "1",
        "Service": "linura-s17-qualification",
    }
    if any(facts.get(key) != value for key, value in required.items()):
        raise RuntimeError(
            "real native session does not satisfy the S17 bootstrap contract"
        )
    if re.fullmatch(r"[A-Za-z0-9]{1,64}", facts.get("Id", "")) is None:
        raise RuntimeError("native session identity is unsupported")
    if re.fullmatch(r"[1-9][0-9]{0,19}", facts.get("TimestampMonotonic", "")) is None:
        raise RuntimeError("native session generation is absent or noncanonical")


# Independent guest-side attestation of the exact distribution daemon profile.
# This is required before accepting native owner bootstrap, not a substitute
# for the owner's D-Bus/systemd peer guard or an authorization decision.
POLKIT_IMAGE = "/usr/lib/polkit-1/polkitd"
POLKIT_ARGV = (POLKIT_IMAGE, "--no-debug", "--log-level=notice")


def validate_native_polkit_process(
    facts: dict[str, str], cmdline: bytes, status: dict[str, str], uid: int
) -> dict[str, object]:
    required = {
        "ActiveState": "active",
        "SubState": "running",
        "FragmentPath": "/usr/lib/systemd/system/polkit.service",
        "DropInPaths": "",
    }
    if any(facts.get(name) != value for name, value in required.items()):
        raise RuntimeError("native Polkit supervised service identity differs")
    pid_text = facts.get("MainPID", "")
    if re.fullmatch(r"[1-9][0-9]{0,9}", pid_text) is None or int(pid_text) <= 1:
        raise RuntimeError("native Polkit supervised PID is invalid")
    invocation = facts.get("InvocationID", "")
    if re.fullmatch(r"[0-9a-f]{32}", invocation) is None or invocation == "0" * 32:
        raise RuntimeError("native Polkit invocation is not fresh and canonical")
    if not 0 < uid < 2**32 or not cmdline.endswith(b"\x00"):
        raise RuntimeError("native Polkit process credentials are invalid")
    expected_command = (
        b"\x00".join(word.encode("ascii") for word in POLKIT_ARGV) + b"\x00"
    )
    if cmdline != expected_command or len(cmdline) > 512:
        raise RuntimeError("native Polkit process argv differs from pinned launch")
    if status.get("Uid", "").split() != [str(uid)] * 4:
        raise RuntimeError(
            "native Polkit process UID differs from local service account"
        )
    if (
        len(facts.get("ExecStart", "")) > 4096
        or facts.get("ExecStart", "").count("{") != 1
        or facts.get("ExecStart", "").count("}") != 1
    ):
        raise RuntimeError("native Polkit systemd launch metadata is malformed")
    start = facts["ExecStart"]
    if not start.startswith("{") or not start.endswith("}"):
        raise RuntimeError("native Polkit systemd launch metadata is malformed")
    entries: dict[str, str] = {}
    for entry in start[1:-1].split(";"):
        key, separator, value = entry.strip().partition("=")
        if not separator or key in entries or not key:
            raise RuntimeError("native Polkit systemd launch metadata is ambiguous")
        entries[key] = value.strip()
    if (
        entries.get("path") != POLKIT_IMAGE
        or entries.get("argv[]") != " ".join(POLKIT_ARGV)
        or entries.get("ignore_errors") != "no"
        or entries.get("pid") != pid_text
    ):
        raise RuntimeError("native Polkit systemd argv differs from running daemon")
    return {
        "pid": int(pid_text),
        "uid": uid,
        "invocation": invocation,
        "image": POLKIT_IMAGE,
        "argv": list(POLKIT_ARGV),
    }


def inspect_native_polkit() -> dict[str, object]:
    # Called only from inspect() after the disposable-guest guard. Compare the
    # running kernel process and the supervised systemd record, not the unit
    # filename alone. No authorization credentials or PAM responses are read.
    query = (
        "systemctl",
        "show",
        "polkit.service",
        "--no-pager",
        "--property=ActiveState,SubState,FragmentPath,DropInPaths,"
        "MainPID,InvocationID,ExecStart",
    )
    facts = properties(*query)
    pid_text = facts.get("MainPID", "")
    if re.fullmatch(r"[1-9][0-9]{0,9}", pid_text) is None:
        raise RuntimeError("native Polkit daemon has no supervised process")
    pid = int(pid_text)
    image = Path(POLKIT_IMAGE)
    for path in (Path("/usr/lib/systemd/system/polkit.service"), image):
        for parent in reversed(path.parents):
            metadata = parent.lstat()
            if (
                not stat.S_ISDIR(metadata.st_mode)
                or metadata.st_uid != 0
                or metadata.st_mode & 0o022
            ):
                raise RuntimeError("native Polkit binary/unit parent is mutable")
        metadata = path.lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_nlink != 1
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError("native Polkit binary/unit is mutable or substituted")
    if Path(f"/proc/{pid}/exe").resolve() != image:
        raise RuntimeError("native Polkit executing image differs from systemd")
    proc_cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    expected_uid = command("id", "-u", "polkitd")
    if re.fullmatch(r"[1-9][0-9]{0,9}", expected_uid) is None:
        raise RuntimeError("native Polkit local service user is missing")
    verified = validate_native_polkit_process(
        facts,
        proc_cmdline,
        properties_from_proc(Path(f"/proc/{pid}/status")),
        int(expected_uid),
    )
    fresh = properties(*query)
    if any(
        fresh.get(key) != facts.get(key)
        for key in ("MainPID", "InvocationID", "ExecStart", "ActiveState", "SubState")
    ):
        raise RuntimeError(
            "native Polkit supervised identity changed during inspection"
        )
    return verified


def automatic_watcher_state(wire: str) -> tuple[str, str]:
    # Only fixed systemd categories may enter failure diagnostics. Never retain
    # arbitrary property values, unit names, process arguments or journal text.
    if len(wire) > 128:
        raise RuntimeError("automatic native owner watcher reply exceeds its bound")
    values: dict[str, str] = {}
    for line in wire.splitlines():
        name, separator, value = line.partition("=")
        if not separator or name in values:
            raise RuntimeError("automatic native owner watcher reply is malformed")
        values[name] = value
    if (
        set(values) != {"ActiveState", "Result"}
        or values["ActiveState"]
        not in {"active", "inactive", "activating", "deactivating", "failed"}
        or values["Result"]
        not in {
            "success",
            "resources",
            "start-limit-hit",
            "unit-start-limit-hit",
            "trigger-limit-hit",
        }
    ):
        raise RuntimeError("automatic native owner watcher state is unsupported")
    return values["ActiveState"], values["Result"]


def wait_for_automatic_watcher(uid: int) -> None:
    # user@ can become active before its ordered dependent path has started.
    # Observe readiness within the original ten-second allowance; never start,
    # reset or enable the watcher to manufacture automatic activation.
    deadline = time.monotonic() + 10
    for _ in range(100):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        result = subprocess.run(
            [
                "systemctl",
                "show",
                "--property=ActiveState,Result",
                f"linura-security-owner@{uid}.path",
            ],
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=remaining,
        )
        if time.monotonic() >= deadline:
            break
        if result.returncode != 0:
            raise RuntimeError("automatic native owner watcher observation failed")
        state, outcome = automatic_watcher_state(result.stdout)
        if state == "active" and outcome == "success":
            return
        if (
            state not in {"inactive", "activating", "deactivating"}
            or outcome != "success"
        ):
            raise RuntimeError(
                "automatic native owner watcher is unavailable: "
                f"state={state}; result={outcome}"
            )
        time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
    raise RuntimeError("automatic native owner watcher readiness timed out")


def inspect_s21_runtime(provision, boot: str, owner_uid: int) -> dict:
    marker = provision.S21_AUTHORITY_MARKER
    provision.require_root_file(marker)
    with marker.open("rb") as stream:
        binding = stream.read(513)
    pattern = (
        rb"LNS21Q:1\nsource_sha=([0-9a-f]{40})\nboot_id="
        + boot.encode("ascii")
        + rb"\nauthority_sha256=([0-9a-f]{64})\n"
    )
    match = re.fullmatch(pattern, binding)
    if match is None:
        raise RuntimeError(
            "native S21 runtime has another exact source or boot binding"
        )
    source, authority_sha = (field.decode("ascii") for field in match.groups())
    provision.require_root_file(provision.SOURCE_SHA_FILE)
    if provision.SOURCE_SHA_FILE.read_text(encoding="ascii") != source + "\n":
        raise RuntimeError(
            "native S21 runtime source marker differs from its authority"
        )
    provision.require_root_file(provision.OWNER_BUILD_SHA)
    with provision.OWNER_BUILD_SHA.open("rb") as stream:
        owner_build = stream.read(66)
    if re.fullmatch(rb"[0-9a-f]{64}\n", owner_build) is None:
        raise RuntimeError("native S21 protected owner build digest is malformed")
    owner_sha = owner_build[:-1].decode("ascii")
    expected_hashes = {"authority": authority_sha, "owner": owner_sha}
    result = {}
    for role, unit, image, uid in (
        (
            "authority",
            "linura-authorityd.service",
            "linura-authorityd",
            pwd.getpwnam("linura-authority").pw_uid,
        ),
        ("executor", "linura-executor-session.service", "linura-executor-session", 0),
        (
            "protection",
            "linura-display-protection.service",
            "linura-executor-session",
            0,
        ),
        (
            "owner",
            f"linura-security-owner@{owner_uid}.service",
            "linura-security-owner",
            owner_uid,
        ),
    ):
        query = (
            "/usr/bin/systemctl",
            "show",
            unit,
            "--property=MainPID,InvocationID,ActiveState",
        )
        before = properties(*query)
        if (
            set(before) != {"MainPID", "InvocationID", "ActiveState"}
            or before["ActiveState"] != "active"
            or re.fullmatch(r"[1-9][0-9]{0,9}", before["MainPID"]) is None
            or re.fullmatch(r"[0-9a-f]{32}", before["InvocationID"]) is None
            or before["InvocationID"] == "0" * 32
        ):
            raise RuntimeError(
                "native S21 runtime service is not independently supervised"
            )
        pid = int(before["MainPID"])
        process = Path(f"/proc/{pid}")
        executable = process / "exe"
        expected = Path("/usr/lib/linura") / image
        provision.require_root_file(expected)
        installed = expected.stat()

        def exact_process_uid() -> bool:
            return (
                properties_from_proc(process / "status").get("Uid", "").split()
                == [str(uid)] * 4
            )

        if not 1 < pid < 2**31 or not exact_process_uid():
            raise RuntimeError("native S21 runtime executes as another service owner")
        with executable.open("rb") as stream:
            pinned = os.fstat(stream.fileno())
            if (pinned.st_dev, pinned.st_ino, pinned.st_size) != (
                installed.st_dev,
                installed.st_ino,
                installed.st_size,
            ) or not 1 <= pinned.st_size <= 256 * 1024 * 1024:
                raise RuntimeError(
                    "native S21 runtime executes another immutable binary"
                )
            value = hashlib.file_digest(stream, "sha256").hexdigest()
            after = os.fstat(stream.fileno())
        live = executable.stat()
        if (
            (live.st_dev, live.st_ino, live.st_size, live.st_ctime_ns)
            != (pinned.st_dev, pinned.st_ino, pinned.st_size, pinned.st_ctime_ns)
            or after.st_ctime_ns != pinned.st_ctime_ns
            or properties(*query) != before
            or not exact_process_uid()
            or value != expected_hashes.get(role, value)
        ):
            raise RuntimeError("native S21 runtime identity changed during observation")
        result[role] = {
            "pid": pid,
            "invocation": before["InvocationID"],
            "sha256": value,
        }
    if provision.BOOT_ID.read_text(encoding="ascii").strip() != boot:
        raise RuntimeError("native S21 runtime observation changed boot")
    return {
        "source_sha": source,
        "boot_id": boot,
        "services": result,
        "observer_sha256": provision.stock_observer_digest(source),
    }


def startup_refusal(uid: int, leader: int, invocation: str) -> str:
    # Diagnostic only, after refusal. The PAM leader can log outside its
    # service unit. Match exact messages and never forward journal text.
    denied = "KMS: DRM_IOCTL_MODE_CREATE_DUMB failed: Permission denied"
    sample = "linura-security-owner: startup/native-sample"
    try:
        result = subprocess.run(
            [
                "/usr/bin/journalctl",
                "--boot",
                "--quiet",
                "--no-pager",
                "--output=cat",
                "--lines=8",
                f"_UID={uid}",
                f"_PID={leader}",
                "_EXE=/usr/bin/Hyprland",
                "MESSAGE=" + denied,
                "+",
                f"_SYSTEMD_UNIT=linura-security-owner@{uid}.service",
                "_SYSTEMD_INVOCATION_ID=" + invocation,
                "MESSAGE=" + sample,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unclassified"
    lines = result.stdout.splitlines() if result.returncode == 0 else []
    if denied.encode("ascii") in lines:
        return "kms-dumb-buffer-denied"
    if sample.encode("ascii") in lines:
        return "native-sample"
    return "unclassified"


def compositor_leader_failure(leader: int) -> str:
    if leader > 1:
        return "image-mismatch-or-exit"
    # Report only fixed categories. Never retry startup or accept a later PID.
    state = properties(
        "systemctl",
        "show",
        "--property=ExecMainCode,ExecMainStatus",
        "linura-s17-session.service",
    )
    code = state.get("ExecMainCode")
    status = state.get("ExecMainStatus")
    if code == "1":
        return "exited-cleanly" if status == "0" else "exited-unsuccessfully"
    if code in {"2", "3"}:
        return "terminal-hangup" if status == "1" else "terminated-by-signal"
    return "no-main-process"


BACKLIGHT_SOCKET = Path("/run/linura-backlight-check/start")
BACKLIGHT_DENIAL = "linura-backlight: diagnostic refused at caller-session"
BACKLIGHT_RELEASE = (
    "linura-backlight: challenged worker completed single-use inventory read"
)
BACKLIGHT_SUCCESS = "linura-backlight: verified original-login empty inventory"
BACKLIGHT_EXIT = "linura-backlight: diagnostic refused at worker-connect"


def listen_for_login(account: str) -> socket.socket:
    BACKLIGHT_SOCKET.parent.mkdir(mode=0o755)
    BACKLIGHT_SOCKET.parent.chmod(0o755)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(str(BACKLIGHT_SOCKET))
    os.chown(BACKLIGHT_SOCKET, 0, pwd.getpwnam(account).pw_gid)
    BACKLIGHT_SOCKET.chmod(0o660)
    listener.listen(1)
    listener.settimeout(5)
    return listener


def authority_instance() -> tuple[str, str]:
    state = properties(
        "systemctl",
        "show",
        "--property=MainPID,InvocationID,ActiveState",
        "linura-authorityd.service",
    )
    if (
        state["ActiveState"] != "active"
        or not re.fullmatch("[1-9][0-9]{0,9}", state["MainPID"])
        or not re.fullmatch("[a-f0-9]{32}", state["InvocationID"])
    ):
        raise RuntimeError("no supervised backlight authority")
    return state["MainPID"], state["InvocationID"]


def backlight_events(instance: tuple[str, str]) -> str:
    pid, invocation = instance
    return command(
        "/usr/bin/journalctl",
        "--quiet",
        "--no-pager",
        "-b",
        "-o",
        "cat",
        "-n",
        "5",
        "_SYSTEMD_UNIT=linura-authorityd.service",
        f"_SYSTEMD_INVOCATION_ID={invocation}",
        f"_PID={pid}",
        f"MESSAGE={BACKLIGHT_DENIAL}",
        f"MESSAGE={BACKLIGHT_RELEASE}",
        f"MESSAGE={BACKLIGHT_SUCCESS}",
        f"MESSAGE={BACKLIGHT_EXIT}",
    )


def inspect_backlight_absence(
    provision, listener: socket.socket, uid: int, session: str, client: list[str]
) -> dict:
    images = provision.installed_backlight_entry()
    inventory = Path("/sys/class/backlight")
    instance = authority_instance()
    if any(inventory.iterdir()) or backlight_events(instance):
        raise RuntimeError("expected a fresh guest without a physical backlight")
    subprocess.run(
        [
            *client,
            "/usr/bin/python3",
            "-I",
            "-S",
            str(ROOT / "probe-backlight-login.py"),
            "--entry-refusals",
        ],
        cwd="/",
        env={"PATH": "/usr/bin"},
        stdin=subprocess.DEVNULL,
        timeout=6,
        check=True,
    )
    # Same account, outside this graphical PAM login. An unavailable program,
    # timeout, or signal is never a successful refusal.
    denied = subprocess.run(
        [
            *client,
            "/usr/lib/linura/linura-backlight-probe",
        ],
        cwd="/",
        env={"PATH": "/usr/bin"},
        stdin=subprocess.DEVNULL,
        timeout=5,
        check=False,
    )
    command("/usr/bin/journalctl", "--sync")
    if denied.returncode != 1 or backlight_events(instance) != BACKLIGHT_DENIAL:
        raise RuntimeError("out-of-session backlight probe was not refused")
    with listener:
        peer, _ = listener.accept()
        BACKLIGHT_SOCKET.unlink()
        BACKLIGHT_SOCKET.parent.rmdir()
    with peer:
        peer.settimeout(6)
        pid, caller, _ = struct.unpack(
            "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        manager = (
            "busctl",
            "--system",
            "call",
            "org.freedesktop.login1",
            "/org/freedesktop/login1",
            "org.freedesktop.login1.Manager",
        )
        expected = command(*manager, "GetSession", "s", session)
        if (
            caller != uid
            or pid <= 1
            or not re.fullmatch(
                r'o "/org/freedesktop/login1/session/[A-Za-z0-9_]+"', expected
            )
            or command(*manager, "GetSessionByPID", "u", str(pid)) != expected
        ):
            raise RuntimeError("backlight fixture did not inherit the original login")
        peer.sendall(b"?")
        if peer.recv(2) != b"+":
            raise RuntimeError("installed backlight probe failed in graphical login")
        command("/usr/bin/journalctl", "--sync")
        if (
            authority_instance() != instance
            or backlight_events(instance).splitlines()
            != [BACKLIGHT_DENIAL, BACKLIGHT_RELEASE, BACKLIGHT_SUCCESS, BACKLIGHT_EXIT]
            or any(inventory.iterdir())
            or provision.installed_backlight_entry() != images
        ):
            raise RuntimeError("missing, duplicate or stale backlight observation")

        # Type=dbus startup waits for Authority1 to be owned. Preserve the
        # original login, compositor and Polkit process during replacement.
        provision.require_disposable_guest()
        subprocess.run(
            ["/usr/bin/systemctl", "restart", "linura-authorityd.service"],
            timeout=30,
            check=True,
        )
        replacement = authority_instance()
        if (
            replacement[0] == instance[0]
            or replacement[1] == instance[1]
            or backlight_events(replacement)
            or command(*manager, "GetSessionByPID", "u", str(pid)) != expected
        ):
            raise RuntimeError(
                "backlight authority restart did not replace only Control"
            )
        peer.sendall(b"R")
        if peer.recv(2) != b"+":
            raise RuntimeError("backlight restart refusal or fresh acquisition failed")
        command("/usr/bin/journalctl", "--sync")
        if (
            authority_instance() != replacement
            or backlight_events(replacement).splitlines()
            != [BACKLIGHT_EXIT, BACKLIGHT_RELEASE, BACKLIGHT_SUCCESS]
            or any(inventory.iterdir())
            or provision.installed_backlight_entry() != images
        ):
            raise RuntimeError(
                "backlight evidence did not survive service revalidation"
            )
    return {
        "claim": "original-login-empty-inventory-only",
        "images": images,
        "outside_login_refused": True,
        "foreign_peer_refused": True,
        "unsafe_entry_refused": True,
        "authority_pid": int(instance[0]),
        "authority_invocation": instance[1],
        "replacement_pid": int(replacement[0]),
        "replacement_invocation": replacement[1],
        "worker_exit_refused": True,
        "polkit_challenge_required": True,
        "single_use_inventory": True,
        "brightness_qualified": False,
    }


def storage_daemon_invocation(sender: str, broker: tuple[str, ...]) -> str:
    fields = properties(
        "systemctl",
        "show",
        "udisks2.service",
        "--no-pager",
        "--property=MainPID,InvocationID,ActiveState,SubState,FragmentPath,DropInPaths,BusName,Type",
    )
    pid = fields.get("MainPID", "")
    invocation = fields.get("InvocationID", "")
    image = Path("/usr/lib/udisks2/udisksd")
    if (
        not re.fullmatch(r"[1-9][0-9]{0,9}", pid)
        or not 1 < int(pid) < 2**31
        or not re.fullmatch("[0-9a-f]{32}", invocation)
        or invocation == "0" * 32
        or fields.get("ActiveState") != "active"
        or fields.get("SubState") != "running"
        or fields.get("FragmentPath") != "/usr/lib/systemd/system/udisks2.service"
        or fields.get("DropInPaths") != ""
        or fields.get("Type") != "dbus"
        or fields.get("BusName") != "org.freedesktop.UDisks2"
        or command(*broker, "GetConnectionUnixProcessID", "s", sender) != f"u {pid}"
        or Path(f"/proc/{pid}/exe").resolve(strict=True) != image
    ):
        raise RuntimeError("unverified supervised UDisks2 invocation")
    expected = os.fsencode(image) + b"\0"
    with Path(f"/proc/{pid}/cmdline").open("rb") as stream:
        if stream.read(len(expected) + 1) != expected:
            raise RuntimeError("unexpected UDisks2 launch")
    return invocation


def disposable_kernel_disk() -> tuple[Path, int, int]:
    """Read only the dedicated QEMU disk. Never choose a device by enumeration order."""
    disks = list(Path("/sys/class/block").iterdir())
    if not 1 <= len(disks) <= 128:
        raise RuntimeError("unsupported block inventory")
    matches: list[Path] = []
    for disk in disks:
        if not re.fullmatch(r"sd[a-z]{1,3}", disk.name):
            continue
        physical = disk.resolve(strict=True)
        for parent in physical.parents:
            if not (parent / "idVendor").is_file() or not (parent / "serial").is_file():
                continue
            if (parent / "serial").read_text(
                encoding="ascii"
            ).strip() == "LINURA-S21-4":
                matches.append(disk)
            break
    if len(matches) != 1:
        raise RuntimeError("expected exactly one dedicated USB inventory disk")
    disk = matches[0]
    dev = (disk / "dev").read_text(encoding="ascii").strip()
    if not re.fullmatch(r"[1-9][0-9]{0,6}:[0-9]{1,7}", dev):
        raise RuntimeError("invalid guest disk identity")
    major, minor = (int(n) for n in dev.split(":"))
    number = os.makedev(major, minor)
    node = (Path("/dev") / disk.name).lstat()
    sequence = int((disk / "diskseq").read_text(encoding="ascii"))
    if (
        not stat.S_ISBLK(node.st_mode)
        or node.st_rdev != number
        or sequence <= 0
        or (disk / "removable").read_text(encoding="ascii").strip() != "1"
        or int((disk / "size").read_text(encoding="ascii")) != 131072
    ):
        raise RuntimeError("unexpected disposable kernel media")
    return disk, number, sequence


def storage_service_identity() -> tuple[str, str]:
    broker = (
        "/usr/bin/busctl",
        "--system",
        "--timeout=3s",
        "call",
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    owner = command(*broker, "GetNameOwner", "s", "org.freedesktop.UDisks2")
    if not re.fullmatch(r's ":[0-9]+\.[0-9]+"', owner):
        raise RuntimeError("unidentified native UDisks2 daemon")
    sender = owner[3:-1]
    if command(*broker, "GetConnectionUnixUser", "s", sender) != "u 0":
        raise RuntimeError("unexpected UDisks2 service user")
    return sender, storage_daemon_invocation(sender, broker)


def storage_inventory_sample() -> dict[str, object]:
    disk, number, sequence = disposable_kernel_disk()
    service = "org.freedesktop.UDisks2"
    root = "/org/freedesktop/UDisks2"
    bus = ("/usr/bin/busctl", "--system", "--timeout=3s")
    version = command(
        *bus,
        "get-property",
        service,
        root + "/Manager",
        service + ".Manager",
        "Version",
    )
    if not re.fullmatch(r's "[0-9]+(?:\.[0-9]+){1,3}"', version):
        raise RuntimeError("unidentified native UDisks2 daemon")
    sender, invocation = storage_service_identity()
    get = (*bus, "get-property", sender)
    block = (*get, root + "/block_devices/" + disk.name, service + ".Block")
    target = command(*block, "Drive")
    if not re.fullmatch(r'o "/org/freedesktop/UDisks2/drives/[a-zA-Z0-9_]+"', target):
        raise RuntimeError("unresolved removable drive")
    drive = (*get, target[3:-1], service + ".Drive")
    if (
        command(*block, "DeviceNumber") != f"t {number}"
        or command(*block, "Size") != "t 67108864"
        or command(*block, "Configuration") != "a(sa{sv}) 0"
        or command(*drive, "ConnectionBus") != 's "usb"'
        or command(*drive, "MediaAvailable") != "b true"
        or command(*drive, "Removable") != "b true"
        or storage_service_identity() != (sender, invocation)
        or int((disk / "diskseq").read_text(encoding="ascii")) != sequence
    ):
        raise RuntimeError("UDisks2 and kernel USB inventory differ")
    return {
        "claim": "udisks2-disposable-inventory-only",
        "version": version[3:-1],
        "device_number": number,
        "block_path": block[-2],
        "drive_path": target[3:-1],
        "disk_sequence": sequence,
        "size_bytes": 67108864,
        "provider_owner": sender,
        "provider_invocation": invocation,
        "kernel_usb": True,
        "provider_agrees": True,
        "transactions_qualified": False,
    }


def storage_replacement(
    first: dict[str, object], fresh: dict[str, object], old_owner_state: str
) -> dict[str, object]:
    # Only the service generation may change. The same removable medium,
    # insertion, version and device number must survive both observations.
    expected = first | {
        "provider_owner": fresh["provider_owner"],
        "provider_invocation": fresh["provider_invocation"],
    }
    if (
        old_owner_state != "b false"
        or first["provider_owner"] == fresh["provider_owner"]
        or first["provider_invocation"] == fresh["provider_invocation"]
        or expected != fresh
    ):
        raise RuntimeError("UDisks2 replacement or media continuity is unproven")
    return first | {
        "replacement_owner": fresh["provider_owner"],
        "replacement_invocation": fresh["provider_invocation"],
        "old_owner_gone": True,
    }


STORAGE_SOCKET = Path("/run/linura-s21-storage")
STORAGE_OBSERVER = Path("/opt/s21-storage-observer")
BROKER = (
    "/usr/bin/busctl",
    "--system",
    "--timeout=3s",
    "call",
    "org.freedesktop.DBus",
    "/org/freedesktop/DBus",
    "org.freedesktop.DBus",
)


def storage_listener() -> socket.socket:
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(STORAGE_SOCKET))
    os.chown(STORAGE_SOCKET, 0, pwd.getpwnam("linura").pw_gid)
    STORAGE_SOCKET.chmod(0o660)
    listener.listen(1)
    listener.settimeout(5)
    return listener


def storage_session(
    pid: int, uid: int, session: str, leader: int, generation: str
) -> None:
    manager = (
        "/usr/bin/busctl",
        "--system",
        "--timeout=3s",
        "call",
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    obj = command(*manager, "GetSession", "s", session)
    image = Path(f"/proc/{pid}/exe")
    if (
        pid <= 1
        or uid == 0
        or not re.fullmatch(r'o "/org/freedesktop/login1/session/[A-Za-z0-9_]+"', obj)
        or command(*manager, "GetSessionByPID", "u", str(pid)) != obj
        or image.resolve(strict=True) != STORAGE_OBSERVER
        or not image.samefile(STORAGE_OBSERVER)
    ):
        raise RuntimeError("unverified graphical storage observer")
    current = properties("loginctl", "show-session", session, "--no-pager")
    validate_session(current, uid, leader)
    if (
        current["Id"] != session
        or current["TimestampMonotonic"] != generation
        or current.get("LockedHint") != "no"
    ):
        raise RuntimeError("graphical storage login changed")


def read_subject(peer: socket.socket, pid: int, uid: int) -> str:
    n = int.from_bytes(peer.recv(1), "big")
    if not 4 <= n <= 128:
        raise RuntimeError("invalid native subject length")
    data = b""
    while len(data) < n:
        part = peer.recv(n - len(data))
        if not part:
            raise RuntimeError("truncated native subject")
        data += part
    name = data.decode("ascii")
    verify_subject(name, pid, uid)
    return name


def check_inventory_binding(
    peer: socket.socket, sample: dict[str, object], subject: str, ns: os.stat_result
) -> str:
    # Rust independently discovers the one blank USB drive via ObjectManager.
    # Compare its complete selection to the kernel and individual busctl reads.
    digest = hashlib.sha256()
    for part in (
        b"linura.s21.guest.inventory.v1",
        str(sample["provider_owner"]).encode("ascii"),
        subject.encode("ascii"),
        str(sample["block_path"]).encode("ascii"),
        str(sample["drive_path"]).encode("ascii"),
        int(str(sample["device_number"])).to_bytes(8, "big"),
        int(str(sample["size_bytes"])).to_bytes(8, "big"),
        ns.st_dev.to_bytes(8, "big"),
        ns.st_ino.to_bytes(8, "big"),
    ):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    expected = digest.hexdigest().encode("ascii")
    while expected:
        data = peer.recv(len(expected))
        if not data or not expected.startswith(data):
            raise RuntimeError("native ObjectManager and guest USB evidence differ")
        expected = expected[len(data) :]
    return digest.hexdigest()


def check_inventory_namespace(peer: socket.socket, pid: int, device: int) -> str:
    # Corroborate the observer's strict disposition against the same
    # process. Neither a read error nor a duplicate is an empty namespace.
    with Path(f"/proc/{pid}/mountinfo").open("rb") as stream:
        raw = stream.read(1048577)
    if not raw.endswith(b"\n") or len(raw) > 1048576:
        raise RuntimeError("unverified storage mount table")
    target = f"{os.major(device)}:{os.minor(device)}".encode("ascii")
    paths = set()
    stacked = False
    for line in raw.splitlines():
        fields = line.split(b" ")
        if len(fields) < 10 or fields[2] == target:
            raise RuntimeError("invalid or mounted inventory disk")
        if fields[4] in paths:
            stacked = True
        paths.add(fields[4])
    if peer.recv(1) != (b"S" if stacked else b"U"):
        raise RuntimeError("wrong strict mount namespace disposition")
    return "stack-denied" if stacked else "unstacked"


def verify_subject(name: str, pid: int, uid: int) -> None:
    if (
        uid <= 0
        or pid <= 1
        or not re.fullmatch(r":[0-9]+\.[0-9]+", name)
        or command(*BROKER, "GetConnectionUnixUser", "s", name) != f"u {uid}"
        or command(*BROKER, "GetConnectionUnixProcessID", "s", name) != f"u {pid}"
    ):
        raise RuntimeError("wrong storage policy subject")


def send_owner(peer: socket.socket, sample: dict[str, object]) -> None:
    owner = str(sample["provider_owner"]).encode("ascii")
    if not re.fullmatch(rb":[0-9]+\.[0-9]+", owner) or not 4 <= len(owner) <= 128:
        raise RuntimeError("invalid native service owner")
    peer.sendall(bytes([len(owner)]) + owner)


def challenge_lock(peer: socket.socket, expected: bytes) -> None:
    peer.sendall(b"?")
    for byte in expected:
        if peer.recv(1) != bytes([byte]):
            raise RuntimeError("incorrect disposable raw lock or access observation")


def raw_read_only(disk: Path) -> int:
    return os.open(
        Path("/dev") / disk.name,
        os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
    )


def open_disposable_node(disk: Path, number: int, first: dict[str, object]) -> int:
    fd = raw_read_only(disk)
    try:
        node = os.fstat(fd)
        if (
            not stat.S_ISBLK(node.st_mode)
            or node.st_rdev != number
            or node.st_uid != 0
            or node.st_nlink != 1
            or int((disk / "diskseq").read_text(encoding="ascii"))
            != first["disk_sequence"]
        ):
            raise RuntimeError("unverified disposable lock target")
        return fd
    except BaseException:
        os.close(fd)
        raise


def foreign_raw_open(
    provision,
    disk: Path,
    number: int,
    first: dict[str, object],
    observer_ns: os.stat_result,
) -> None:
    # Single-threaded guest supervisor only. No mount, write, ioctl or lock.
    # The login receives the next challenge only after this child has exited.
    provision.require_disposable_guest()
    if first != storage_inventory_sample():
        raise RuntimeError("foreign access target changed")
    pid = os.fork()
    if pid == 0:
        try:
            signal.alarm(4)
            os.unshare(os.CLONE_NEWNS)
            if os.path.samestat(observer_ns, os.stat("/proc/self/ns/mnt")):
                os._exit(1)
            os.close(open_disposable_node(disk, number, first))
        except BaseException:
            os._exit(1)
        os._exit(0)
    child, status = os.waitpid(pid, 0)
    if child != pid or status != 0:
        raise RuntimeError("foreign raw access was not established")


def storage_lock_cycle(
    provision,
    peer: socket.socket,
    first: dict[str, object],
    observer_ns: os.stat_result,
) -> None:
    # Only the unique blank QEMU USB disk already matched by serial, dev_t,
    # insertion generation, size and daemon. Never write to the disk.
    provision.require_disposable_guest()
    number = int(str(first["device_number"]))
    disk = Path(f"/sys/dev/block/{os.major(number)}:{os.minor(number)}").resolve(
        strict=True
    )
    if (
        not re.fullmatch(r"sd[a-z]{1,3}", disk.name)
        or first != storage_inventory_sample()
    ):
        raise RuntimeError("guest removable target changed")
    challenge_lock(peer, b"00")
    fd = open_disposable_node(disk, number, first)
    try:
        if first != storage_inventory_sample():
            raise RuntimeError("guest removable target changed")
        # No advisory lock yet. The login must independently detect the
        # raw open and remember it even after this descriptor closes.
        challenge_lock(peer, b"0B")
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        challenge_lock(peer, b"DB")
    finally:
        os.close(fd)
    challenge_lock(peer, b"0B")
    challenge_lock(peer, b"00")
    foreign_raw_open(provision, disk, number, first, observer_ns)
    challenge_lock(peer, b"0B")
    if peer.recv(1) != b"=" or first != storage_inventory_sample():
        raise RuntimeError("storage subject changed during lock challenge")


REFERENCE_OBSERVER = Path("/opt/s21-reference-observer")
REFERENCE_UNIT = (
    "/usr/bin/systemd-run",
    "--quiet",
    "--collect",
    "--wait",
    "--pipe",
    "-p",
    "RuntimeMaxSec=5s",
    "-p",
    "TimeoutStopSec=1s",
    "-p",
    "User=linura-s21-refs",
    "-p",
    "PrivateTmp=yes",
    "-p",
    "ProcSubset=pid",
    "-p",
    "PrivateDevices=yes",
    "-p",
    "PrivateNetwork=yes",
    "-p",
    "NoNewPrivileges=yes",
    "-p",
    "ProtectHome=yes",
    "-p",
    "ProtectSystem=strict",
    "-p",
    "ProtectControlGroups=yes",
    "-p",
    "ProtectKernelTunables=yes",
    "-p",
    "RestrictNamespaces=yes",
    "-p",
    "MemoryDenyWriteExecute=yes",
    "-p",
    "SystemCallArchitectures=native",
    "-p",
    "LimitCORE=0",
    "-p",
    "CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
    "-p",
    "AmbientCapabilities=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
    "-p",
    "SystemCallFilter=@default @basic-io open openat openat2 access faccessat faccessat2 "
    "fstat stat lstat newfstatat statx readlink readlinkat fstatfs statfs "
    "getdents64 pidfd_open poll ppoll fcntl rt_sigaction rt_sigprocmask sigaltstack "
    "prlimit64 sched_getaffinity getuid geteuid getrandom",
    "-p",
    "SystemCallFilter=~@network-io @mount @debug ptrace process_vm_readv process_vm_writev pidfd_getfd open_by_handle_at",
    "--",
    str(REFERENCE_OBSERVER),
)


def check_reference_scope(number: int, sequence: int, expected: bytes) -> None:
    # Observe the supervisor itself. No PID, path or device comes from a client.
    ns = os.stat("/proc/self/ns/mnt")
    fields = Path("/proc/self/stat").read_bytes().rsplit(b") ", 1)[1].split()
    request = struct.pack(
        ">6Q", os.getpid(), int(fields[19]), ns.st_dev, ns.st_ino, number, sequence
    )
    result = subprocess.run(
        REFERENCE_UNIT, input=request, stdout=subprocess.PIPE, timeout=8, check=True
    )
    if result.stdout != expected:
        raise RuntimeError("incorrect independent raw reference observation")


def fresh_open_result(disk: Path, inherited: os.stat_result) -> str:
    # Only EPERM from open itself demonstrates denial. A later metadata
    # failure must never be reported as a successful device restriction.
    try:
        extra = raw_read_only(disk)
    except PermissionError as exc:
        if exc.errno != errno.EPERM:
            raise
        return "denied"
    try:
        if not os.path.samestat(inherited, os.fstat(extra)):
            raise RuntimeError("fresh disposable open reached another inode")
        return "allowed"
    finally:
        os.close(extra)


def device_filter_challenge(provision) -> None:
    # Only the disposable read-only descriptor supplied by the guarded
    # parent. The cgroup can deny a new open but cannot revoke this one.
    provision.require_disposable_guest()
    _, number, sequence = disposable_kernel_disk()
    sample: dict[str, object] = {"device_number": number, "disk_sequence": sequence}
    disk = Path(f"/sys/dev/block/{os.major(number)}:{os.minor(number)}").resolve(
        strict=True
    )
    node = os.fstat(0)
    if (
        not stat.S_ISBLK(node.st_mode)
        or node.st_rdev != number
        or node.st_nlink != 1
        or node.st_uid != 0
        or fcntl.fcntl(0, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
        or not re.fullmatch(r"sd[a-z]{1,3}", disk.name)
        or int((disk / "diskseq").read_text(encoding="ascii"))
        != sample["disk_sequence"]
        or disposable_kernel_disk()[1:] != (number, sequence)
    ):
        raise RuntimeError("unverified inherited disposable device")
    result = fresh_open_result(disk, node)
    if disposable_kernel_disk()[1:] != (number, sequence):
        raise RuntimeError("device changed during policy challenge")
    if os.pread(0, 1, 0) != b"\x00":
        raise RuntimeError("inherited disposable descriptor changed")
    print(f"new-open-{result}-existing-readable")


def queued_device_challenge(provision) -> None:
    # The sender closed its last handle before the unit was launched.
    # No disk FD was inherited. The queued message itself holds a reference.
    provision.require_disposable_guest()
    disk, number, sequence = disposable_kernel_disk()
    node = (Path("/dev") / disk.name).lstat()
    if fresh_open_result(disk, node) != "denied":
        raise RuntimeError("fresh access survived the device restriction")
    with socket.socket(fileno=0) as peer:
        if peer.family != socket.AF_UNIX or peer.type != socket.SOCK_SEQPACKET:
            raise RuntimeError("unexpected transfer transport")
        peer.settimeout(2)
        if peer.recv(2) != b"?":
            raise RuntimeError("missing queued transfer challenge")
        try:
            data, fds, flags, _ = socket.recv_fds(peer, 2, 1, socket.MSG_CMSG_CLOEXEC)
        except PermissionError as exc:
            if exc.errno != errno.EPERM:
                raise
            disposition = "receive-denied"
        else:
            try:
                if (
                    data != b"R"
                    or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                    or len(fds) != 1
                    or not os.path.samestat(node, os.fstat(fds[0]))
                    or fcntl.fcntl(fds[0], fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
                ):
                    raise RuntimeError("unverified transferred reference")
                # Requires the pinned Arch Python (trackfd added in 3.13).
                # Fail on older interpreters, never silently keep a duplicate.
                options = {"trackfd": False}
                mapping = mmap.mmap(
                    fds[0], mmap.PAGESIZE, access=mmap.ACCESS_READ, **options
                )
            finally:
                for fd in fds:
                    os.close(fd)
            with mapping:
                if mapping[0] != 0:
                    raise RuntimeError("unexpected disposable media contents")
            disposition = "mapped-after-close"
    if disposable_kernel_disk()[1:] != (number, sequence):
        raise RuntimeError("device changed during transfer")
    print(disposition)


def queued_device_checks(provision, sample: dict[str, object]) -> list[str]:
    provision.require_disposable_guest()
    disk, number, sequence = disposable_kernel_disk()
    if number != sample["device_number"] or sequence != sample["disk_sequence"]:
        raise RuntimeError("transfer target changed")
    result = []
    for restricted, expected in (
        (False, "mapped-after-close"),
        (True, "receive-denied"),
    ):
        sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with sender, receiver:
            sender.settimeout(2)
            sender.sendall(b"?")
            fd = open_disposable_node(disk, number, sample)
            try:
                if socket.send_fds(sender, [b"R"], [fd]) != 1:
                    raise RuntimeError("incomplete descriptor transfer")
            finally:
                os.close(fd)
            options = [
                "DevicePolicy=closed",
                "NoNewPrivileges=yes",
                "CapabilityBoundingSet=",
                "PrivateMounts=yes",
                "RestrictNamespaces=yes",
                "SystemCallArchitectures=native",
                "TimeoutStopSec=1s",
                "RuntimeMaxSec=10s",
            ]
            if restricted:
                options += [
                    "SystemCallFilter=~recvmsg recvmmsg pidfd_getfd io_uring_setup io_uring_register io_uring_enter",
                    "SystemCallErrorNumber=EPERM",
                ]
            unit = subprocess.run(
                [
                    "/usr/bin/systemd-run",
                    "--quiet",
                    "--collect",
                    "--wait",
                    "--pipe",
                    *(arg for option in options for arg in ("-p", option)),
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    str(ROOT / "check-native-session.py"),
                    "--queued-device-challenge",
                ],
                stdin=receiver.fileno(),
                stdout=subprocess.PIPE,
                timeout=13,
                check=True,
            )
            if unit.stdout != (expected + "\n").encode("ascii"):
                raise RuntimeError("unexpected transfer policy disposition")
            result.append(expected)
        if disposable_kernel_disk()[1:] != (number, sequence):
            raise RuntimeError("transfer generation changed")
    return result


def provision_reference_account(provision) -> None:
    # DynamicUser implies RestrictSUIDSGID, which denies openat2 even
    # for O_RDONLY. Keep the kernel path restrictions and use a dedicated
    # locked, non-login identity in this disposable guest only.
    provision.require_disposable_guest()
    name = "linura-s21-refs"
    try:
        pwd.getpwnam(name)
    except KeyError:
        pass
    else:
        raise RuntimeError("pre-existing reference account")
    subprocess.run(
        ["/usr/bin/systemd-sysusers", "-"],
        input=b"u linura-s21-refs - - / /usr/bin/nologin\n",
        check=True,
        timeout=5,
    )
    account = pwd.getpwnam(name)
    if (
        account.pw_uid == 0
        or account.pw_gid == 0
        or account.pw_shell != "/usr/bin/nologin"
        or set(os.getgrouplist(name, account.pw_gid)) != {account.pw_gid}
    ):
        raise RuntimeError("unexpected reference account")


def independent_storage_checks(provision, sample: dict[str, object]) -> str:
    provision.require_disposable_guest()
    digest = provision.release_image_digest(REFERENCE_OBSERVER)
    if (
        stat.S_IMODE(REFERENCE_OBSERVER.stat().st_mode) != 0o755
        or sample != storage_inventory_sample()
    ):
        raise RuntimeError("untrusted independent observer or disk")
    number = int(str(sample["device_number"]))
    sequence = int(str(sample["disk_sequence"]))
    disk = Path(f"/sys/dev/block/{os.major(number)}:{os.minor(number)}").resolve(
        strict=True
    )
    if not re.fullmatch(r"sd[a-z]{1,3}", disk.name):
        raise RuntimeError("unexpected disposable node")
    check_reference_scope(number, sequence, b"0")
    fd = open_disposable_node(disk, number, sample)
    try:
        check_reference_scope(number, sequence, b"R")
        # Identical subject, sandbox and disk. Change only DevicePolicy.
        for policy, expected in (
            ("auto", b"new-open-allowed-existing-readable\n"),
            ("closed", b"new-open-denied-existing-readable\n"),
        ):
            result = subprocess.run(
                [
                    "/usr/bin/systemd-run",
                    "--quiet",
                    "--collect",
                    "--wait",
                    "--pipe",
                    "-p",
                    f"DevicePolicy={policy}",
                    "-p",
                    "NoNewPrivileges=yes",
                    "-p",
                    "CapabilityBoundingSet=",
                    "-p",
                    "RuntimeMaxSec=10s",
                    "-p",
                    "TimeoutStopSec=1s",
                    "--",
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    str(ROOT / "check-native-session.py"),
                    "--device-filter-challenge",
                ],
                stdin=fd,
                stdout=subprocess.PIPE,
                timeout=13,
                check=True,
            )
            if result.stdout != expected:
                raise RuntimeError("unverified kernel device policy")
    finally:
        os.close(fd)
    check_reference_scope(number, sequence, b"0")
    if (
        sample != storage_inventory_sample()
        or provision.release_image_digest(REFERENCE_OBSERVER) != digest
    ):
        raise RuntimeError("independent observer or disposable node changed")
    return digest


def storage_observations(
    provision,
    listener: socket.socket,
    uid: int,
    session: str,
    leader: int,
    generation: str,
    native_polkit,
) -> dict[str, object]:
    with listener:
        peer, _ = listener.accept()
        STORAGE_SOCKET.unlink()
    with peer:
        peer.settimeout(6)
        pid, caller, _ = struct.unpack(
            "3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if caller != uid:
            raise RuntimeError("foreign login attempted storage observation")
        digest = provision.release_image_digest(STORAGE_OBSERVER)
        if stat.S_IMODE(STORAGE_OBSERVER.stat().st_mode) != 0o755:
            raise RuntimeError("unexpected storage observer mode")
        storage_session(pid, uid, session, leader, generation)
        first = storage_inventory_sample()
        if (
            first != storage_inventory_sample()
            or inspect_native_polkit() != native_polkit
        ):
            raise RuntimeError("native inventory or authorization service changed")
        namespace = Path(f"/proc/{pid}/ns/mnt")
        initial_ns = namespace.stat()
        send_owner(peer, first)
        original = read_subject(peer, pid, uid)
        first_binding = check_inventory_binding(peer, first, original, initial_ns)
        disposition = check_inventory_namespace(
            peer, pid, int(str(first["device_number"]))
        )
        storage_lock_cycle(provision, peer, first, initial_ns)
        provision.require_disposable_guest()
        command("systemctl", "restart", "udisks2.service")
        fresh = storage_inventory_sample()
        gone = command(*BROKER, "NameHasOwner", "s", str(first["provider_owner"]))
        result = storage_replacement(first, fresh, gone)
        send_owner(peer, fresh)
        replacement = read_subject(peer, pid, uid)
        second_binding = check_inventory_binding(peer, fresh, replacement, initial_ns)
        if disposition != check_inventory_namespace(
            peer, pid, int(str(fresh["device_number"]))
        ):
            raise RuntimeError("changed inventory mount namespace disposition")
        verify_subject(original, pid, uid)
        storage_session(pid, uid, session, leader, generation)
        if (
            original == replacement
            or first_binding == second_binding
            or not os.path.samestat(initial_ns, namespace.stat())
            or fresh != storage_inventory_sample()
            or inspect_native_polkit() != native_polkit
            or provision.release_image_digest(STORAGE_OBSERVER) != digest
        ):
            raise RuntimeError("unstable replacement or authorization service")
        peer.sendall(b"+")
        if peer.recv(1) != b"+" or peer.recv(1) != b"":
            raise RuntimeError("incomplete storage observer shutdown")
        provision_reference_account(provision)
        transfer = queued_device_checks(provision, fresh)
        reference_digest = independent_storage_checks(provision, fresh)
        # No raw provider path or namespace identifier enters the artifact.
        del result["block_path"], result["drive_path"]
        return result | {
            "inventory_bindings": [first_binding, second_binding],
            "strict_mount_view": disposition,
            "observer_sha256": digest,
            "reference_sha256": reference_digest,
            "usb_defaults": "automatic",
            "queued_transfer": transfer,
            "reference_cycle": ["absent", "held-before-start", "absent"],
            "device_policy": ["allowed", "denied-existing-readable"],
            "subject": original,
            "replacement_subject": replacement,
            "login_uid": uid,
            "login_session": session,
            "login_generation": generation,
            "raw_lock_cycle": ["clear", "busy", "clear"],
            "raw_open_cycle": ["quiet", "unlocked-open", "locked", "closed-veto"],
            "foreign_open_cycle": ["quiet", "closed-veto"],
            "base_policies_observed": True,
            "pinned_replacement_refused": True,
        }


def disposable_provision():
    spec = importlib.util.spec_from_file_location(
        "s17_guest_provision", ROOT / "provision-native-session.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("disposable guest guard is missing")
    provision = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(provision)
    provision.require_disposable_guest()
    return provision


def inspect(
    *,
    backlight_absence: bool = False,
    storage_inventory: bool = False,
    s21_storage: bool = False,
) -> dict[str, object]:
    provision = disposable_provision()
    if s21_storage and (backlight_absence or storage_inventory):
        raise RuntimeError("managed storage requires its own login")
    account = provision.STORAGE_LOGIN if s21_storage else "linura"
    uid_text = command("id", "-u", account)
    if re.fullmatch(r"[1-9][0-9]{3,9}", uid_text) is None:
        raise RuntimeError("qualification owner UID is unsupported")
    uid = int(uid_text)
    if uid >= 2**32:
        raise RuntimeError("qualification UID exceeds the native contract")
    if s21_storage and provision.check_storage_profile() != uid:
        raise RuntimeError("managed storage account changed")
    provider = storage_service_identity() if s21_storage else None
    # Keep even the read-only CLI clients inside the managed UID's slice.
    client = (
        [
            "systemd-run",
            "--quiet",
            "--collect",
            "--wait",
            "--pipe",
            f"--slice=user-{uid}.slice",
            f"--uid={uid}",
            "--",
        ]
        if s21_storage
        else ["runuser", "-u", account, "--"]
    )
    # Recreate first-login ordering. Do not manually enable/start the owner's
    # watcher: its installed root user@ dependency is the production mechanism.
    subprocess.run(["loginctl", "disable-linger", account], check=True, timeout=15)
    subprocess.run(
        ["systemctl", "restart", f"user@{uid}.service"], check=True, timeout=30
    )
    wait_for_automatic_watcher(uid)
    if storage_inventory and not backlight_absence:
        raise RuntimeError("storage observer requires original graphical login")
    storage_peer = storage_listener() if storage_inventory else None
    listener = listen_for_login(account) if backlight_absence or s21_storage else None
    subprocess.run(
        ["systemctl", "start", "linura-s17-session.service"], check=True, timeout=30
    )
    leader = int(
        command(
            "systemctl",
            "show",
            "--property=MainPID",
            "--value",
            "linura-s17-session.service",
        )
    )
    if leader <= 1 or Path(f"/proc/{leader}/exe").resolve() != Path(
        "/usr/bin/Hyprland"
    ):
        raise RuntimeError(
            "the real compositor is not the service's executing leader "
            f"({compositor_leader_failure(leader)})"
        )
    native_display_candidate = provision.inspect_display_candidate(leader)
    native_secure_entry = inspect_native_compositor_entry(leader, uid, account)
    deadline = time.monotonic() + 20
    facts: dict[str, str] | None = None
    while time.monotonic() < deadline:
        rows = command(
            "loginctl", "list-sessions", "--no-legend", "--no-pager"
        ).splitlines()
        if len(rows) > 16:
            raise RuntimeError("native session enumeration is ambiguous")
        candidates = []
        for row in rows:
            session = row.split()[0]
            if re.fullmatch(r"[A-Za-z0-9]{1,64}", session) is None:
                raise RuntimeError("native session handle is unsupported")
            state = properties("loginctl", "show-session", session, "--no-pager")
            if state.get("Service") == "linura-s17-qualification":
                candidates.append(state)
        if len(candidates) > 1:
            raise RuntimeError("duplicate native qualification sessions")
        if candidates:
            subprocess.run(
                ["loginctl", "activate", candidates[0]["Id"]], check=True, timeout=10
            )
            facts = properties(
                "loginctl", "show-session", candidates[0]["Id"], "--no-pager"
            )
            validate_session(facts, uid, leader)
            break
        time.sleep(0.1)
    if facts is None:
        raise RuntimeError("no genuine PAM/logind session appeared")
    lock = ""
    while time.monotonic() < deadline:
        query = subprocess.run(
            [*client, "/usr/bin/linuractl", "own-session-lock"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        )
        if query.returncode == 0:
            lock = query.stdout.strip()
            break
        time.sleep(0.1)
    invocation = command(
        "systemctl",
        "show",
        "--property=InvocationID",
        "--value",
        f"linura-security-owner@{uid}.service",
    )
    if re.fullmatch(r"[0-9a-f]{32}", invocation) is None:
        raise RuntimeError("native owner invocation is missing")
    uuid = f"{invocation[:8]}-{invocation[8:12]}-{invocation[12:16]}-{invocation[16:20]}-{invocation[20:]}"
    boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    expected = f"resource=session:lock:{boot}:{uid}:{facts['Id']}:{facts['TimestampMonotonic']}:{uuid}:1"
    if not lock:
        raise RuntimeError(
            "native security owner did not publish an own-session identity "
            f"({startup_refusal(uid, leader, invocation)})"
        )
    if lock != expected:
        raise RuntimeError(
            "public own-session identity does not match the real native bootstrap"
        )
    # This strict guard remains part of the actual production startup.
    capability = command(
        "/usr/bin/getcap", "-n", "/usr/lib/linura/linura-security-owner"
    )
    if capability != "/usr/lib/linura/linura-security-owner cap_ipc_lock=ep":
        raise RuntimeError(
            "native owner capability is not the fixed secure-exec contract"
        )
    owner_pid = int(
        command(
            "systemctl",
            "show",
            "--property=MainPID",
            "--value",
            f"linura-security-owner@{uid}.service",
        )
    )
    owner_status = properties_from_proc(Path(f"/proc/{owner_pid}/status"))
    if owner_status.get("NoNewPrivs") != "0" or any(
        owner_status.get(name) != "0000000000000000"
        for name in ("CapInh", "CapPrm", "CapEff", "CapAmb")
    ):
        raise RuntimeError(
            "native owner did not enter the required post-drop process state"
        )
    # The automatically activated owner requires and orders polkit.service.
    # A cold boot has no provisioning-time daemon; attest its fresh supervised
    # identity after that normal activation, before accepting any bootstrap.
    native_polkit = inspect_native_polkit()
    # Execute the real public no-model discovery client against the exact built
    # compositor. This is a read-only bootstrap assertion, not S21 execution,
    # restoration, hotplug, physical visibility or secure-coverage acceptance.
    discovery = command(*client, "/usr/bin/linuractl", "own-display-snapshot")
    validate_display_discovery(
        discovery,
        lock.removeprefix("resource="),
        f"LNDL:1;display:topology:{boot}:{uid}:{facts['Id']}:{facts['TimestampMonotonic']}:{facts['Seat']}:",
        time.time_ns() // 1_000_000,
    )
    backlight = None
    if listener is not None:
        worker_client = [f"/usr/bin/{client[0]}", *client[1:]]
        backlight = inspect_backlight_absence(
            provision, listener, uid, facts["Id"], worker_client
        )
        if inspect_native_polkit() != native_polkit:
            raise RuntimeError("Polkit changed during backlight qualification")
        fresh_discovery = command(*client, "/usr/bin/linuractl", "own-display-snapshot")
        validate_display_discovery(
            fresh_discovery,
            lock.removeprefix("resource="),
            f"LNDL:1;display:topology:{boot}:{uid}:{facts['Id']}:{facts['TimestampMonotonic']}:{facts['Seat']}:",
            time.time_ns() // 1_000_000,
        )
    native_loader_refusal = inspect_native_egl_override_refusal(leader)
    report: dict[str, object] = {
        "schema_version": 1,
        "claim": "native-session-bootstrap-only",
        "session": facts,
        "compositor_pid": leader,
        "native_display_compositor_build": native_display_candidate,
        "native_compositor_secure_entry": native_secure_entry,
        "native_compositor_loader_refusal": native_loader_refusal,
        "native_owner_pid": owner_pid,
        "native_polkit_supervision": native_polkit,
        "lock_resource": lock.removeprefix("resource="),
        "file_capability": capability,
        "automatic_owner_activation": True,
        "native_sleep_gate_installed_asset_digests": inspect_sleep_gate_assets(),
        "native_sleep_gate_enforcement_qualified": False,
        "native_authentication_qualified": False,
        "s17_complete": False,
        "release_support_promotion": False,
    }
    if (
        provision.S21_AUTHORITY_MARKER.exists()
        or provision.S21_AUTHORITY_MARKER.is_symlink()
    ):
        report["s21_runtime_binding"] = inspect_s21_runtime(provision, boot, uid)
    if s21_storage:
        scope = f"0::/user.slice/user-{uid}.slice/session-{facts['Id']}.scope"
        if (
            Path(f"/proc/{leader}/cgroup").read_text(encoding="ascii").strip() != scope
            or provision.check_storage_profile() != uid
            or storage_service_identity() != provider
        ):
            raise RuntimeError("managed storage lost session confinement")
        report["storage_bootstrap"] = {
            "record_observer_sha256": provision.attest_record_observer(),
            "provider_sha256": provision.storage_provider().attest(provision),
            "graphical_uid": uid,
            "provider_calls_denied": True,
            "admission_qualified": False,
        }
    if backlight is not None:
        report["backlight_absence"] = backlight
    if storage_peer is not None:
        provision.require_disposable_guest()
        report["storage_inventory"] = storage_observations(
            provision,
            storage_peer,
            uid,
            facts["Id"],
            leader,
            facts["TimestampMonotonic"],
            native_polkit,
        )
    return report


def inspect_native_egl_override_refusal(leader: int) -> dict[str, object]:
    unit = "/etc/systemd/system/linura-s17-session.service"
    fixture = ROOT / "fixtures/linura-s17-session.service"
    if bounded_asset(Path(unit)) != bounded_asset(fixture):
        raise RuntimeError("native compositor loader fixture differs from exact source")
    expected = b"Environment=__EGL_VENDOR_LIBRARY_FILENAMES=/usr/lib/linura/qualification/linura-s21-egl-vendor.json\n"
    if expected not in bounded_asset(fixture):
        raise RuntimeError("native compositor loader attack input is absent")

    def service():
        values = properties(
            "/usr/bin/systemctl",
            "show",
            "linura-s17-session.service",
            "--property=MainPID,InvocationID,ActiveState,SubState",
            "--no-pager",
        )
        if (
            set(values) != {"MainPID", "InvocationID", "ActiveState", "SubState"}
            or values["MainPID"] != str(leader)
            or values["ActiveState"] != "active"
            or values["SubState"] != "running"
            or re.fullmatch(r"[0-9a-f]{32}", values["InvocationID"]) is None
            or values["InvocationID"] == "0" * 32
        ):
            raise RuntimeError(
                "native compositor loader service identity is unavailable"
            )
        return values

    before = service()
    journal = [
        "/usr/bin/journalctl",
        "--no-pager",
        "--quiet",
        "--output=cat",
        "-n",
        "1",
        "_SYSTEMD_INVOCATION_ID=" + before["InvocationID"],
    ]
    # Require an actual journal for this invocation before interpreting absence
    # of the fixed constructor marker. Never retain arbitrary native log text.
    if not command(*journal):
        raise RuntimeError("native compositor loader journal is unavailable")
    result = subprocess.run(
        journal + ["--grep=^linura-loader-canary:loaded$"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=5,
    )
    if (
        result.returncode not in {0, 1}
        or result.stdout
        or result.stderr
        or service() != before
    ):
        raise RuntimeError(
            "native compositor loaded the EGL canary or lost journal continuity"
        )
    return {
        "egl_vendor_override_refused": True,
        "compositor_invocation": before["InvocationID"],
    }


def properties_from_proc(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="ascii")
    if len(text) > 16384:
        raise RuntimeError("native process status exceeds its bound")
    return dict(
        (key, value.strip())
        for key, separator, value in (line.partition(":") for line in text.splitlines())
        if separator
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--backlight-absence", action="store_true")
    parser.add_argument("--storage-inventory", action="store_true")
    parser.add_argument("--s21-storage", action="store_true")
    challenges = parser.add_mutually_exclusive_group()
    challenges.add_argument("--device-filter-challenge", action="store_true")
    challenges.add_argument("--queued-device-challenge", action="store_true")
    args = parser.parse_args()
    if args.device_filter_challenge or args.queued_device_challenge:
        if args.backlight_absence or args.storage_inventory or args.s21_storage:
            parser.error("device policy challenge must run independently")
        guest = disposable_provision()
        if args.queued_device_challenge:
            queued_device_challenge(guest)
        else:
            device_filter_challenge(guest)
    else:
        print(
            json.dumps(
                inspect(
                    backlight_absence=args.backlight_absence,
                    storage_inventory=args.storage_inventory,
                    s21_storage=args.s21_storage,
                ),
                indent=2,
                sort_keys=True,
            )
        )
