#!/usr/bin/env python3
"""Fixed ephemeral authentication and progress in the disposable native guest.

No response is accepted in arguments, environment, logs or retained fixtures.
Distribution PAM/Polkit and production authority checks are never changed.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import time

ROOT = Path("/opt/linura-source/qualification/v010/session-security")
ENVIRONMENT = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
DISPLAY_PREFIX = "linura-s21-display: "
UEVENT_COUNTER = Path("/sys/kernel/uevent_seqnum")
UEVENT_LIMIT = 1024
HELPER_START = "7d4958e842da4a758f6c1cdc7b36dcc5"
DISPLAY_STAGES = (
    "owner-window",
    "owner-wire-status",
    "owner-wire-poll-expired",
    "owner-wire-denied",
    "owner-wire-invalid-status",
    "owner-wire-output-global-removed",
    "owner-wire-protected-global-removed",
    "owner-wire-roundtrip",
    "owner-wire-incomplete",
    "owner-ready-regressed",
    "owner-focus-epoch",
    "owner-armed-focus",
    "owner-review-arm",
    "owner-review-armed",
    "owner-review-complete",
    "owner-review-revision-refused",
    "owner-authentication-arm",
    "owner-authentication-ready",
    "owner-auth-origin-refused",
    "owner-auth-frame-refused",
    "owner-prompt-scope-refused",
    "owner-polkit-origin-refused",
    "owner-polkit-users-refused",
    "owner-polkit-request",
    "owner-identity-input-ready",
    "owner-identity-input-retired",
    "owner-pam-challenge",
    "owner-pam-prepare-refused",
    "owner-pam-frame-refused",
    "owner-pam-input-ready",
    "owner-pam-revision-refused",
    "control-polkit-request",
    "control-polkit-refused",
    "control-polkit-approved",
    "control-display-consumed",
    "control-apply-dispatch",
    "control-apply-no-reply",
    "control-apply-rejected",
    "control-attempt-unavailable",
    "control-verifier-refused",
    "control-ordinary-root-peer",
    "control-ordinary-root-call",
    "control-ordinary-root-checkpoint",
    "control-ordinary-root-recheck",
    "control-ordinary-root-identity",
    "control-ordinary-root-budget",
    "control-ordinary-completing",
    "control-ordinary-spend-read",
    "control-ordinary-frame-read",
    "control-ordinary-reconciled",
    "control-ordinary-transferring",
    "root-ordinary-control-attested",
    "root-ordinary-checkpoint-retained",
    "root-ordinary-control-rechecked",
    "control-ordinary-producer-start",
    "control-ordinary-producer-root-attested",
    "control-ordinary-producer-root-rechecked",
    "control-ordinary-history-open",
    "control-ordinary-history-read",
    "control-ordinary-original-read",
    "control-ordinary-layout-session-coverage-read",
    "control-ordinary-frame-reread",
    "control-ordinary-spend-reread",
    "control-ordinary-first-proof-retained",
    "control-ordinary-completion-retained",
    "control-ordinary-transfer-root-attested",
    "control-ordinary-transfer-owner-attested",
    "control-ordinary-transfer-frame-read",
    "control-ordinary-transfer-reserving-grant",
    "control-ordinary-transfer-grant-returned",
    "control-ordinary-transfer-owner-call",
    "control-ordinary-transfer-owner-replied",
    "owner-ordinary-transfer-admission",
    "owner-ordinary-transfer-review",
    "owner-ordinary-transfer-ack",
    "owner-ordinary-transfer-readback",
    "compositor-ordinary-transfer-precondition",
    "compositor-ordinary-transfer-physical",
    "compositor-ordinary-transfer-grant",
    "compositor-ordinary-transfer-revalidation",
    "compositor-ordinary-transfer-lifetime",
    "compositor-ordinary-transfer-activate",
    "compositor-ordinary-transfer-current",
    "control-ordinary-power-entered",
    "control-ordinary-power-peers-attested",
    "control-ordinary-power-parent-verified",
    "control-ordinary-power-record-prepared",
    "control-ordinary-power-current-verified",
    "control-ordinary-power-root-reserving",
    "control-ordinary-power-root-reserved",
    "control-ordinary-power-owner-call",
    "control-ordinary-power-owner-replied",
    "control-ordinary-power-root-readback",
    "root-ordinary-power-reservation-current",
    "root-ordinary-power-parent-verified",
    "root-ordinary-power-reservation-retained",
    "root-ordinary-power-spend-attested",
    "root-ordinary-power-spend-current",
    "root-ordinary-power-spend-retained",
    "owner-ordinary-power-admission",
    "owner-ordinary-power-binding",
    "owner-ordinary-power-deadline",
    "owner-ordinary-power-material",
    "owner-ordinary-power-ack",
    "owner-ordinary-power-ack-deadline",
    "owner-ordinary-power-peer-recheck",
    "compositor-ordinary-power-precondition",
    "compositor-ordinary-power-physical",
    "compositor-ordinary-power-root-spend",
    "compositor-ordinary-power-post-spend",
    "compositor-ordinary-power-readback",
    "executor-protection-begun",
    "executor-begin-role",
    "executor-begin-root-peer",
    "executor-begin-call",
    "executor-begin-reply",
    "executor-begin-recheck",
    "root-begin-peer",
    "root-begin-busy",
    "root-begin-reservation",
    "root-begin-kernel",
    "root-begin-deadline",
    "root-begin-recheck",
    "root-uevent-sysfs",
    "root-uevent-sequence",
    "root-uevent-socket",
    "root-uevent-buffer",
    "root-uevent-bind",
    "root-uevent-power",
    "root-uevent-sequence-gap",
    "root-uevent-sequence-conflict",
    "root-uevent-loopback-source",
    "root-uevent-device-change",
    "root-uevent-sequence-race",
    "root-uevent-drain",
    "root-uevent-connector",
    "root-ordinary-control",
    "root-ordinary-admission",
    "root-ordinary-original-before",
    "root-ordinary-control-recheck",
    "root-ordinary-original-after",
    "root-ordinary-witness",
    "root-ordinary-witness-poisoned",
    "root-ordinary-checkpoint",
    "root-ordinary-kernel-before",
    "root-ordinary-kernel-after",
    "root-ordinary-power",
    "root-ordinary-startup",
    "executor-checkpoint-ready",
    "executor-checkpoint-refused",
    "executor-owner-replied",
    "executor-owner-refused",
    "executor-protection-refused",
    "root-checkpoint-startup",
    "root-checkpoint-witness",
    "owner-apply-sample-refused",
    "owner-apply-proof-refused",
    "owner-apply-native",
    "compositor-apply-received",
    "compositor-apply-fence",
    "compositor-apply-rejected",
    "compositor-modeset-buffer-refused",
    "compositor-modeset-test-refused",
    "compositor-restore-draining",
    "compositor-restore-unavailable",
    "compositor-modeset-target-refused",
    "compositor-modeset-opaque-refused",
    "compositor-opaque-renderer",
    "compositor-opaque-buffer-ownership",
    "compositor-opaque-buffer-size",
    "compositor-opaque-context",
    "compositor-opaque-framebuffer",
    "compositor-opaque-render-begin",
    "compositor-opaque-clear",
    "compositor-opaque-render-end",
    "compositor-modeset-protection-refused",
    "compositor-modeset-commit-refused",
    "compositor-modeset-committed",
    "compositor-disable-refused",
    "compositor-disable-committed",
    "compositor-ordinary-scope",
    "compositor-ordinary-wire",
    "compositor-ordinary-state",
    "compositor-ordinary-consumed",
    "compositor-ordinary-input",
    "compositor-ordinary-current",
    "compositor-ordinary-material",
    "compositor-ordinary-phase",
    "compositor-ordinary-source",
    "compositor-ordinary-clock",
    "compositor-ordinary-review",
    "compositor-ordinary-configure",
    "compositor-ordinary-window-expired",
    "compositor-ordinary-grant-lost",
    "compositor-ordinary-frame-retention",
    "compositor-frame-submit",
    "compositor-frame-present",
    "compositor-status-refresh",
    "compositor-cursor-fence",
    "compositor-cursor-commit",
    "compositor-cursor-applied",
    "compositor-startup-reject",
    "compositor-startup-opaque",
    "compositor-scene-admitted",
    "compositor-surface-attached",
    "compositor-surface-acked",
    "compositor-review-ready",
    "compositor-begin-protection",
    "compositor-begin-input",
    "compositor-begin-held-input",
    "compositor-begin-inventory",
    "compositor-begin-scope",
    "compositor-begin-replay",
    "compositor-begin-retirement",
    "compositor-state-inventory",
    "compositor-state-cancelled",
    "compositor-state-inventory-change",
    "compositor-state-clock-regressed",
    "compositor-state-deadline",
    "compositor-content-commit",
    "compositor-content-bound",
    "compositor-frame-queue",
    "compositor-wire-begin",
    "compositor-wire-attach",
    "compositor-wire-ack",
    "compositor-wire-status",
)


def require_guest() -> None:
    if os.geteuid() != 0:
        raise RuntimeError(
            "native authentication fixture requires the root disposable guest"
        )
    for path in reversed(ROOT.parents):
        metadata = path.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError(
                "native authentication fixture source is not root immutable"
            )
    for path in (ROOT,):
        metadata = path.lstat()
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
        ):
            raise RuntimeError("native authentication fixture directory is untrusted")
    for name in ("native-auth-fixture.py", "provision-native-session.py"):
        metadata = (ROOT / name).lstat()
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != 0
            or metadata.st_mode & 0o022
            or metadata.st_nlink != 1
        ):
            raise RuntimeError("native authentication fixture helper is untrusted")
    spec = importlib.util.spec_from_file_location(
        "s17_auth_provision", ROOT / "provision-native-session.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError("native authentication fixture guest guard is missing")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.require_disposable_guest()


def require_locked_fixture_account() -> None:
    path = Path("/etc/shadow")
    metadata = path.lstat()
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_mode & 0o077
        or metadata.st_nlink != 1
    ):
        raise RuntimeError(
            "native authentication fixture account database is untrusted"
        )
    # Inspect only the fixed disposable account's lock marker. Never retain,
    # return or log a hash; an existing usable password refuses replacement.
    with path.open("rb") as source:
        for _ in range(4096):
            line = source.readline(4097)
            if not line or len(line) > 4096:
                break
            if line.startswith(b"linura:"):
                marker = line.split(b":", 2)[1]
                if marker.startswith((b"!", b"*")):
                    return
                break
    raise RuntimeError(
        "native authentication fixture account is not initially password-locked"
    )


def operate(action: str, response: bytes | None = None) -> None:
    require_guest()
    if action == "set-response":
        require_locked_fixture_account()
        if response is None or re.fullmatch(rb"[a-f0-9]{24}\n", response) is None:
            raise RuntimeError("native authentication fixture response is unsupported")
        arguments = ["/usr/bin/chpasswd"]
        payload = b"linura:" + response
    elif action == "clear-response" and response is None:
        arguments = ["/usr/bin/passwd", "--lock", "linura"]
        payload = None
    else:
        raise RuntimeError("unsupported fixed native authentication fixture action")
    try:
        result = subprocess.run(
            arguments,
            input=payload,
            env=ENVIRONMENT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise RuntimeError(
            "native authentication fixture account operation failed"
        ) from None
    if result.returncode != 0:
        raise RuntimeError(
            "native authentication fixture account operation was refused"
        )
    if action == "clear-response":
        # A subprocess acknowledgement is not proof the password lock returned.
        require_locked_fixture_account()


def display_journal(*, follow: bool = False, timing: bool = False) -> list[str]:
    uid = pwd.getpwnam("linura").pw_uid
    if not 0 < uid < 2**31:
        raise RuntimeError("native display diagnostics owner is unsupported")
    return [
        "/usr/bin/journalctl",
        "--boot=0",
        "--no-pager",
        "--quiet",
        *(["--output=json", "--output-fields=MESSAGE"] if timing else ["--output=cat"]),
        "--lines=16",
        *(["--follow"] if follow else []),
        "--grep=^" + DISPLAY_PREFIX + "(" + "|".join(DISPLAY_STAGES) + ")$",
        f"_SYSTEMD_UNIT=linura-security-owner@{uid}.service",
        "+",
        "_SYSTEMD_UNIT=linura-s17-session.service",
        "+",
        "_SYSTEMD_UNIT=linura-authorityd.service",
        "+",
        "_SYSTEMD_UNIT=linura-executor-session.service",
        "+",
        "_SYSTEMD_UNIT=linura-display-protection.service",
        "+",
        # PAM may move the compositor process into a session scope.
        "_EXE=/usr/bin/Hyprland",
        f"_UID={uid}",
    ]


def display_diagnostics() -> None:
    result = subprocess.run(
        display_journal(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=ENVIRONMENT,
        timeout=3,
        check=False,
    )
    if result.returncode == 1 and not result.stdout:
        print("[]")
        return
    result.check_returncode()
    labels = [
        row.removeprefix(DISPLAY_PREFIX)
        for row in result.stdout.decode("ascii").splitlines()
    ]
    if len(labels) > 16 or any(label not in DISPLAY_STAGES for label in labels):
        raise RuntimeError("native display diagnostics are malformed")
    print(json.dumps(labels))


def kernel_watermark() -> int:
    with UEVENT_COUNTER.open("rb") as counter:
        raw = counter.read(24)
    if re.fullmatch(rb"[1-9][0-9]{0,19}\n", raw) is None:
        raise RuntimeError("native uevent watermark is unavailable")
    value = int(raw)
    if value >= 2**64 - 1:
        raise RuntimeError("native uevent watermark is out of bounds")
    return value


def kernel_sequences(listener: socket.socket) -> set[int]:
    sequences: set[int] = set()
    for _ in range(UEVENT_LIMIT):
        try:
            data, _, flags, sender = listener.recvmsg(8192)
        except BlockingIOError:
            return sequences
        fields = [
            field.removeprefix(b"SEQNUM=")
            for field in data.split(b"\0")
            if field.startswith(b"SEQNUM=")
        ]
        if (
            sender != (0, 1)
            or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or not data.endswith(b"\0")
            or len(fields) != 1
            or re.fullmatch(rb"[1-9][0-9]{0,19}", fields[0]) is None
        ):
            raise RuntimeError("native uevent diagnostic rejected a datagram")
        sequence = int(fields[0])
        if sequence >= 2**64 - 1 or sequence in sequences:
            raise RuntimeError("native uevent diagnostic had ambiguous sequence data")
        sequences.add(sequence)
    raise RuntimeError("native uevent diagnostic exceeded its observation bound")


def helper_starts(raw: bytes, opened_us: int, closed_us: int) -> int:
    rows = raw.splitlines()
    if len(raw) > 16 * 1024 or len(rows) >= 16:
        raise RuntimeError("native Polkit helper diagnostic reached its bound")
    instances: set[str] = set()
    for line in rows:
        item = json.loads(line)
        if not isinstance(item, dict):
            raise RuntimeError("native Polkit helper diagnostic record is unsupported")
        unit = item.get("UNIT")
        timestamp = item.get("__MONOTONIC_TIMESTAMP")
        if (
            item.get("_PID") != "1"
            or not isinstance(unit, str)
            or re.fullmatch(
                r"polkit-agent-helper@[-a-zA-Z0-9_:.\\]{1,190}\.service", unit
            )
            is None
            or not isinstance(timestamp, str)
            or re.fullmatch(r"[1-9][0-9]{0,19}", timestamp) is None
        ):
            raise RuntimeError("native Polkit helper diagnostic record is unsupported")
        if opened_us <= int(timestamp) <= closed_us:
            if unit in instances:
                raise RuntimeError("native Polkit helper diagnostic is ambiguous")
            instances.add(unit)
    return len(instances)


class PolkitUeventProgress:
    def __init__(self, listener: socket.socket) -> None:
        self.listener = listener
        self.started: tuple[int, int] | None = None
        self.completed = 0

    def step(self, label: str) -> None:
        if label == "control-polkit-request":
            kernel_sequences(self.listener)
            self.started = (kernel_watermark(), time.monotonic_ns() // 1000)
        elif label == "control-display-consumed" and self.started is not None:
            initial, opened = self.started
            self.started = None
            self.completed += 1
            final = kernel_watermark()
            closed = time.monotonic_ns() // 1000
            visible = sum(
                initial < seq <= final for seq in kernel_sequences(self.listener)
            )
            advance = final - initial
            if not 0 <= visible <= advance <= UEVENT_LIMIT:
                raise RuntimeError("native uevent diagnostic sample is inconsistent")
            journal = subprocess.run(
                [
                    "/usr/bin/journalctl",
                    "--boot=0",
                    "--no-pager",
                    "--quiet",
                    "--lines=16",
                    "--output=json",
                    "--output-fields=UNIT,_PID",
                    "--unit=polkit-agent-helper@*.service",
                    "_PID=1",
                    "MESSAGE_ID=" + HELPER_START,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=ENVIRONMENT,
                timeout=3,
                check=True,
            )
            helpers = helper_starts(journal.stdout, opened, closed)
            phase = ("apply", "ordinary-release")[self.completed - 1]
            print(
                f"S21 Polkit uevent diagnostic {phase} helpers={helpers} "
                f"global={advance} visible={visible} missing={advance - visible}",
                flush=True,
            )


def timed_display_stage(line: bytes) -> tuple[str, int] | None:
    # journalctl supplies the timestamp at ingestion, independent of SSH
    # buffering. Never forward the record or any of its metadata.
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(entry, dict):
        return None
    message = entry.get("MESSAGE")
    stamp = entry.get("__MONOTONIC_TIMESTAMP")
    if not isinstance(message, str) or not isinstance(stamp, str):
        return None
    label = message.removeprefix(DISPLAY_PREFIX)
    if (
        label == message
        or label not in DISPLAY_STAGES
        or re.fullmatch(r"[0-9]{1,12}", stamp) is None
    ):
        return None
    return label, int(stamp) // 1000


def display_progress(polkit: PolkitUeventProgress | None = None) -> None:
    # One read-only journal subscription for the case. Its own limit also
    # applies if SSH or the host runner disappears during a quiet interval.
    timed = polkit is not None
    stages = {
        (DISPLAY_PREFIX + label + "\n").encode("ascii"): label
        for label in DISPLAY_STAGES
    }
    with subprocess.Popen(
        [
            "/usr/bin/timeout",
            "--kill-after=1s",
            "245s",
            *display_journal(follow=True, timing=timed),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=ENVIRONMENT,
    ) as journal:
        assert journal.stdout is not None
        try:
            continuing = False
            for _ in range(256):
                line = journal.stdout.readline(1024)
                if not line:
                    break
                if not continuing and line.endswith(b"\n"):
                    timing = timed_display_stage(line) if timed else None
                    label = timing[0] if timing is not None else stages.get(line)
                else:
                    timing = label = None
                if label is not None:
                    print("S21 native stage " + label, flush=True)
                    if timing is not None and "ordinary" in label:
                        print(f"S21 guest timing {timing[1]} ms {label}", flush=True)
                    if polkit is not None and polkit.completed < 2:
                        try:
                            polkit.step(label)
                        except (
                            OSError,
                            ValueError,
                            RuntimeError,
                            subprocess.SubprocessError,
                        ):
                            print(
                                "S21 Polkit uevent diagnostic unavailable", flush=True
                            )
                            polkit = None
                continuing = not line.endswith(b"\n")
        finally:
            if journal.poll() is None:
                journal.terminate()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=(
            "set-response",
            "clear-response",
            "display-diagnostics",
            "display-progress",
            "display-polkit-progress",
        ),
    )
    args = parser.parse_args()
    # Guard BEFORE accepting even bounded secret input in an unexpected context.
    require_guest()
    if args.action == "display-diagnostics":
        display_diagnostics()
        return
    if args.action == "display-progress":
        display_progress()
        return
    if args.action == "display-polkit-progress":
        # KOBJECT_UEVENT is Linux netlink protocol 15. The observer never sends.
        with socket.socket(
            socket.AF_NETLINK, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK, 15
        ) as listener:
            listener.bind((0, 1))
            display_progress(PolkitUeventProgress(listener))
        return
    operate(
        args.action,
        sys.stdin.buffer.read(26) if args.action == "set-response" else None,
    )


if __name__ == "__main__":
    main()
