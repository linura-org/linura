#!/usr/bin/env python3
"""Exercise real S17 first-login bootstrap, NOT complete security qualification."""

from __future__ import annotations

import argparse
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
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


def inspect_native_compositor_entry(pid: int, uid: int) -> dict[str, bool]:
    status = properties_from_proc(Path(f"/proc/{pid}/status"))
    with Path(f"/proc/{pid}/auxv").open("rb") as source:
        auxiliary = source.read(1025)
    gid = int(command("/usr/bin/id", "-g", "linura"))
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


def listen_for_login() -> socket.socket:
    BACKLIGHT_SOCKET.parent.mkdir(mode=0o755)
    BACKLIGHT_SOCKET.parent.chmod(0o755)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(str(BACKLIGHT_SOCKET))
    os.chown(BACKLIGHT_SOCKET, 0, pwd.getpwnam("linura").pw_gid)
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
    provision, listener: socket.socket, uid: int, session: str
) -> dict:
    images = provision.installed_backlight_entry()
    inventory = Path("/sys/class/backlight")
    instance = authority_instance()
    if any(inventory.iterdir()) or backlight_events(instance):
        raise RuntimeError("expected a fresh guest without a physical backlight")
    subprocess.run(
        [
            "/usr/bin/runuser",
            "-u",
            "linura",
            "--",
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
            "/usr/bin/runuser",
            "-u",
            "linura",
            "--",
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


def storage_inventory_sample() -> dict[str, object]:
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
    service = "org.freedesktop.UDisks2"
    root = "/org/freedesktop/UDisks2"
    bus = ("/usr/bin/busctl", "--system", "--timeout=3s")
    broker = (
        *bus,
        "call",
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
    )
    version = command(
        *bus,
        "get-property",
        service,
        root + "/Manager",
        service + ".Manager",
        "Version",
    )
    owner = command(*broker, "GetNameOwner", "s", service)
    if not re.fullmatch(r's ":[0-9]+\.[0-9]+"', owner) or not re.fullmatch(
        r's "[0-9]+(?:\.[0-9]+){1,3}"', version
    ):
        raise RuntimeError("unidentified native UDisks2 daemon")
    sender = owner[3:-1]
    if command(*broker, "GetConnectionUnixUser", "s", sender) != "u 0":
        raise RuntimeError("unexpected UDisks2 service user")
    invocation = storage_daemon_invocation(sender, broker)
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
        or command(*broker, "GetNameOwner", "s", service) != owner
        or storage_daemon_invocation(sender, broker) != invocation
        or int((disk / "diskseq").read_text(encoding="ascii")) != sequence
    ):
        raise RuntimeError("UDisks2 and kernel USB inventory differ")
    return {
        "claim": "udisks2-disposable-inventory-only",
        "version": version[3:-1],
        "device_number": number,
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


def inspect(
    *, backlight_absence: bool = False, storage_inventory: bool = False
) -> dict[str, object]:
    spec = importlib.util.spec_from_file_location(
        "s17_guest_provision", ROOT / "provision-native-session.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("disposable guest guard is missing")
    provision = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(provision)
    provision.require_disposable_guest()
    uid_text = command("id", "-u", "linura")
    if re.fullmatch(r"[1-9][0-9]{3,9}", uid_text) is None:
        raise RuntimeError("qualification owner UID is unsupported")
    uid = int(uid_text)
    if uid >= 2**32:
        raise RuntimeError("qualification UID exceeds the native contract")
    # Recreate first-login ordering. Do not manually enable/start the owner's
    # watcher: its installed root user@ dependency is the production mechanism.
    subprocess.run(["loginctl", "disable-linger", "linura"], check=True, timeout=15)
    subprocess.run(
        ["systemctl", "restart", f"user@{uid}.service"], check=True, timeout=30
    )
    wait_for_automatic_watcher(uid)
    listener = listen_for_login() if backlight_absence else None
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
    native_secure_entry = inspect_native_compositor_entry(leader, uid)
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
            ["runuser", "-u", "linura", "--", "/usr/bin/linuractl", "own-session-lock"],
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
    discovery = command(
        "runuser", "-u", "linura", "--", "/usr/bin/linuractl", "own-display-snapshot"
    )
    validate_display_discovery(
        discovery,
        lock.removeprefix("resource="),
        f"LNDL:1;display:topology:{boot}:{uid}:{facts['Id']}:{facts['TimestampMonotonic']}:{facts['Seat']}:",
        time.time_ns() // 1_000_000,
    )
    backlight = None
    if listener is not None:
        backlight = inspect_backlight_absence(provision, listener, uid, facts["Id"])
        if inspect_native_polkit() != native_polkit:
            raise RuntimeError("Polkit changed during backlight qualification")
        fresh_discovery = command(
            "runuser",
            "-u",
            "linura",
            "--",
            "/usr/bin/linuractl",
            "own-display-snapshot",
        )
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
    if backlight is not None:
        report["backlight_absence"] = backlight
    if storage_inventory:
        provision.require_disposable_guest()
        first = storage_inventory_sample()
        if (
            first != storage_inventory_sample()
            or inspect_native_polkit() != native_polkit
        ):
            raise RuntimeError("native inventory or authorization service changed")
        # Fault injection is restricted to this guarded disposable guest.
        # No storage method, filesystem write or physical device is involved.
        provision.require_disposable_guest()
        command("systemctl", "restart", "udisks2.service")
        fresh = storage_inventory_sample()
        gone = command(
            "/usr/bin/busctl",
            "--system",
            "--timeout=3s",
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "NameHasOwner",
            "s",
            str(first["provider_owner"]),
        )
        if (
            fresh != storage_inventory_sample()
            or inspect_native_polkit() != native_polkit
        ):
            raise RuntimeError("unstable replacement or authorization service")
        report["storage_inventory"] = storage_replacement(first, fresh, gone)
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
    print(json.dumps(inspect(**vars(parser.parse_args())), indent=2, sort_keys=True))
