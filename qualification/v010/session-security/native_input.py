"""Bounded qualification-only QMP input/suspend wake; never a product authority.

Only a private local socket belonging to the disposable runner is accepted.
No human-monitor shell, guest agent, arbitrary command, TCP or credential argv.
Component tests of this transport are not native authentication evidence.
"""

from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import time
from typing import Any


MAXIMUM_REPLY = 16384


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate QMP field")
        result[key] = value
    return result


def validate_socket(path: Path) -> None:
    if (
        not path.is_absolute()
        or len(os.fsencode(path)) > 100
        or re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) is None
    ):
        raise RuntimeError("native input socket path is unsupported")
    try:
        parent = path.parent.lstat()
        metadata = path.lstat()
        trusted = (
            path.parent.resolve(strict=True) == path.parent
            and stat.S_ISDIR(parent.st_mode)
            and parent.st_uid == os.getuid()
            and stat.S_IMODE(parent.st_mode) == 0o700
            and stat.S_ISSOCK(metadata.st_mode)
            and metadata.st_uid == os.getuid()
            and metadata.st_nlink == 1
            and stat.S_IMODE(metadata.st_mode) & 0o077 == 0
        )
    except OSError:
        trusted = False
    if not trusted:
        raise RuntimeError("native input socket is not private and runner-owned")


class NativeInput:
    def __init__(self, path: Path, *, expected_pid: int | None = None):
        validate_socket(path)
        self._socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._socket.settimeout(2)
        self._sequence = 0
        self._verified_pid = None
        self._reset_attempted = False
        self._storage_step = 0
        self._buffer = bytearray()
        self._events: deque[dict[str, Any]] = deque()
        try:
            self._socket.connect(str(path))
            if expected_pid is not None:
                peer = self._socket.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
                )
                pid, uid, _ = struct.unpack("3i", peer)
                if expected_pid <= 0 or pid != expected_pid or uid != os.getuid():
                    raise RuntimeError("native input belongs to another QEMU process")
                self._verified_pid = pid
            greeting = self._read(time.monotonic() + 2)
            if set(greeting) != {"QMP"} or not isinstance(greeting["QMP"], dict):
                raise RuntimeError("native input QMP greeting is malformed")
            self._request("qmp_capabilities")
            status = self._request("query-status")
            if (
                not isinstance(status, dict)
                or status.get("running") is not True
                or status.get("status") != "running"
            ):
                raise RuntimeError("native input requires a running qualification VM")
        except Exception:
            self.close()
            raise RuntimeError("native input QMP initialization failed") from None

    def close(self) -> None:
        self._socket.close()

    def __enter__(self) -> NativeInput:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _read(self, deadline: float) -> dict[str, Any]:
        try:
            while b"\n" not in self._buffer:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or len(self._buffer) >= MAXIMUM_REPLY:
                    raise ValueError("bounded QMP message missing")
                self._socket.settimeout(remaining)
                chunk = self._socket.recv(min(4096, MAXIMUM_REPLY - len(self._buffer)))
                if not chunk:
                    raise ValueError("QMP disconnected")
                self._buffer.extend(chunk)
            end = self._buffer.index(b"\n") + 1
            wire = bytes(self._buffer[:end])
            del self._buffer[:end]
            value = json.loads(wire, object_pairs_hook=unique_object)
            if not isinstance(value, dict):
                raise ValueError("QMP object missing")
            return value
        except (OSError, ValueError, RecursionError):
            # Never include wire bytes, responses or credentials in diagnostics.
            raise RuntimeError(
                "native input QMP reply is unavailable or malformed"
            ) from None

    def _request(self, method: str, arguments: dict[str, Any] | None = None) -> Any:
        if method not in {
            "qmp_capabilities",
            "query-status",
            "input-send-event",
            "query-current-machine",
            "system_wakeup",
        }:
            raise RuntimeError("unsupported native input mechanism")
        return self.__exchange(method, arguments)

    def __exchange(self, method: str, arguments: dict[str, Any] | None = None) -> Any:
        self._sequence += 1
        request: dict[str, Any] = {"execute": method, "id": self._sequence}
        if arguments is not None:
            request["arguments"] = arguments
        deadline = time.monotonic() + 2
        try:
            self._socket.settimeout(2)
            self._socket.sendall(
                json.dumps(request, separators=(",", ":")).encode("ascii") + b"\n"
            )
            for _ in range(32):
                if time.monotonic() >= deadline:
                    raise RuntimeError("native input QMP deadline exceeded")
                reply = self._read(deadline)
                if "event" in reply and "id" not in reply:
                    # Guest termination can race the final input acknowledgement.
                    # Retain bounded wire evidence for the transition observer
                    # instead of losing it while waiting for a command reply.
                    if len(self._events) >= 32:
                        raise RuntimeError("native input QMP event budget exceeded")
                    self._events.append(reply)
                    continue
                if (
                    type(reply.get("id")) is not int
                    or reply["id"] != self._sequence
                    or set(reply) != {"id", "return"}
                ):
                    raise RuntimeError("native input QMP response mismatch or denial")
                return reply["return"]
        except OSError:
            raise RuntimeError("native input QMP transport failed") from None
        raise RuntimeError("native input QMP event budget exceeded")

    def require_suspend_wakeup(self) -> None:
        machine = self._request("query-current-machine")
        if (
            not isinstance(machine, dict)
            or machine.get("wakeup-suspend-support") is not True
        ):
            raise RuntimeError(
                "qualification VM cannot safely wake from native suspend"
            )

    def wait_suspended_and_wake(self, budget: int = 75) -> None:
        if type(budget) is not int or not 1 <= budget <= 80:
            raise RuntimeError("native suspend observation budget is unsupported")
        self.require_suspend_wakeup()
        deadline = time.monotonic() + budget
        woke = False
        while time.monotonic() < deadline:
            status = self._request("query-status")
            if time.monotonic() >= deadline:
                break
            if not isinstance(status, dict) or type(status.get("running")) is not bool:
                raise RuntimeError("native suspend QMP state is malformed")
            if status.get("status") == "running" and status["running"] is True:
                if woke:
                    return
            elif status.get("status") == "suspended" and status["running"] is False:
                if not woke:
                    # Exactly one wake, only after independent suspended state.
                    # QMP acknowledgement alone never proves native completion.
                    if self._request("system_wakeup") != {}:
                        raise RuntimeError(
                            "native suspend wake acknowledgement is malformed"
                        )
                    woke = True
            else:
                raise RuntimeError("unexpected native suspend QMP state")
            time.sleep(0.1)
        raise RuntimeError("native suspend/resume exceeded its original deadline")

    def wait_guest_termination(self, purpose: str, budget: int = 80) -> None:
        if (
            purpose not in {"reboot", "power-off"}
            or type(budget) is not int
            or not 1 <= budget <= 80
        ):
            raise RuntimeError("native terminating observation is unsupported")
        expected = "RESET" if purpose == "reboot" else "SHUTDOWN"
        reason = "guest-reset" if purpose == "reboot" else "guest-shutdown"
        self._wait_transition(
            expected, {"guest": True, "reason": reason}, time.monotonic() + budget
        )

    def require_storage_boot(self, guest, root: str, size: int) -> None:
        """Check the live VMM independently of any guest reports."""
        if (
            self._verified_pid is None
            or self._verified_pid != guest.pid
            or guest.poll() is not None
            or self._storage_step not in (0, 4)
        ):
            raise RuntimeError("unavailable storage boot peer")
        status = self.__exchange("query-status")
        kvm = self.__exchange("query-kvm")
        disks = self.__exchange("query-block")
        if (
            status.get("running") is not True
            or status.get("status") != "running"
            or kvm.get("present") is not True
            or kvm.get("enabled") is not True
            or not isinstance(disks, list)
            or len(disks) != 1
        ):
            raise RuntimeError("unexpected storage qualification machine")
        disk = disks[0]
        node = disk["inserted"]
        image = node["image"]
        if (
            disk["qdev"] != "/machine/peripheral/s21-root/virtio-backend"
            or disk["removable"] is not False
            or disk["io-status"] != "ok"
            or node["node-name"] != "linura-root"
            or node["drv"] != "raw"
            or node["active"] is not True
            or node["ro"] is not True
            or node["backing_file_depth"] != 0
            or node["file"] != root
            or image["filename"] != root
            or image["format"] != "raw"
            or image["virtual-size"] != size
            or "backing-image" in image
            or guest.poll() is not None
        ):
            raise RuntimeError("untrusted live storage root")

    def advance_storage(self, guest) -> None:
        """Attach and remove the same sealed medium twice on one private VM."""
        if (
            self._verified_pid is None
            or self._verified_pid != guest.pid
            or guest.poll() is not None
            or self._storage_step >= 4
        ):
            raise RuntimeError("unavailable disposable storage VM")
        step, self._storage_step = self._storage_step, 4
        # Consume the sequence before I/O. Never retry an uncertain hotplug.
        identity = {"id": "linura-s21-probe"}
        if step % 2:
            result = self.__exchange("device_del", identity)
        else:
            result = self.__exchange(
                "device_add",
                {
                    **identity,
                    "driver": "usb-storage",
                    "bus": "linura-s21-storage-usb.0",
                    "port": "1",
                    "drive": "linura-s21-ext4",
                    "serial": "LINURA-S21-4",
                    "removable": True,
                },
            )
        if result != {} or guest.poll() is not None:
            raise RuntimeError("unconfirmed disposable USB transition")
        self._storage_step = step + 1

    def reset_disposable_display(self, console, deadline: float) -> None:
        # A host fault for the private snapshot-only KVM fixture. No guest
        # authority, lifecycle port or general monitor command is exposed.
        if self._verified_pid is None or self._verified_pid != console.pid:
            raise RuntimeError("native reset has no pinned disposable QEMU")
        if self._reset_attempted:
            raise RuntimeError("native reset budget is unavailable")
        console.require_disposable_launch(deadline)
        self._reset_attempted = True
        if self.__exchange("system_reset") != {} or time.monotonic() >= deadline:
            raise RuntimeError("native reset acknowledgement expired or differs")
        self._wait_transition(
            "RESET", {"guest": False, "reason": "host-qmp-system-reset"}, deadline
        )
        console.require_current(deadline)

    def _wait_transition(self, expected: str, data: dict, deadline: float) -> None:
        for _ in range(32):
            if time.monotonic() >= deadline:
                break
            event = self._events.popleft() if self._events else self._read(deadline)
            if time.monotonic() >= deadline:
                break
            if event.get("event") in {"STOP", "RESUME"} and "id" not in event:
                continue
            if (
                set(event) != {"event", "data", "timestamp"}
                or event["event"] != expected
                or event["data"] != data
                or not isinstance(event["data"], dict)
                or event["data"].get("guest") is not data["guest"]
            ):
                raise RuntimeError("native transition was not the required guest event")
            # Corroboration only. Independent native verification must still
            # prove the original session/boot ended for the retained request.
            return
        raise RuntimeError("native terminating event exceeded its original bound")

    def key(self, qcode: str) -> None:
        if re.fullmatch(r"[a-z0-9]|ret|esc|backspace|tab|up|down", qcode) is None:
            raise RuntimeError("unsupported native input key")
        # One physical press/release, not a virtual-keyboard Wayland client.
        acknowledgement = self._request(
            "input-send-event",
            {
                "events": [
                    {
                        "type": "key",
                        "data": {"down": down, "key": {"type": "qcode", "data": qcode}},
                    }
                    for down in (True, False)
                ]
            },
        )
        if acknowledgement != {}:
            # QMP success for hardware input has an empty return object.
            # No receipt, extra fields or malformed acknowledgement proves
            # that the guest has received the event.
            raise RuntimeError("native input QMP hardware acknowledgement is malformed")

    def response(self, ephemeral_response: str) -> None:
        if re.fullmatch(r"[a-z0-9]{24}", ephemeral_response) is None:
            raise RuntimeError("qualification response shape is unsupported")
        for character in ephemeral_response:
            self.key(character)
            # QMP acknowledges enqueueing, not guest consumption. The PC's PS/2
            # device drops scan codes beyond its 16-byte queue; a response burst
            # can lose its final Enter and expire the real protected prompt.
            # Fixed human-speed input fits the original interaction deadline.
            time.sleep(0.05)
        self.key("ret")

    def click(self, x: int, y: int) -> None:
        if (
            type(x) is not int
            or type(y) is not int
            or not (0 <= x <= 32767 and 0 <= y <= 32767)
        ):
            raise RuntimeError("native pointer coordinates are unsupported")
        acknowledgement = self._request(
            "input-send-event",
            {
                "events": [
                    {"type": "abs", "data": {"axis": "x", "value": x}},
                    {"type": "abs", "data": {"axis": "y", "value": y}},
                    {"type": "btn", "data": {"down": True, "button": "left"}},
                    {"type": "btn", "data": {"down": False, "button": "left"}},
                ]
            },
        )
        if acknowledgement != {}:
            # QMP success for hardware input has an empty return object.
            # No receipt, extra fields or malformed acknowledgement proves
            # that the guest has received the event.
            raise RuntimeError("native input QMP hardware acknowledgement is malformed")


def exercise_quarantine(transport, guest, expected: dict, observe) -> None:
    """Same replacement challenge over either guest evidence transport."""
    generations: set[str] = set()
    port = None
    for present in (True, False, True, False):
        transport.advance_storage(guest)
        observed = observe(present)
        generation = observed.pop("generation")
        current = observed.pop("port")
        if observed != expected or guest.poll() is not None:
            raise RuntimeError("storage profile changed across attachment")
        if not present:
            if current is not None or generation is not None:
                raise RuntimeError("storage detachment was not independently confirmed")
            continue
        if (
            not isinstance(current, str)
            or not re.fullmatch(r"[1-9][0-9]{0,2}-1", current)
            or port is not None
            and current != port
            or not isinstance(generation, str)
            or not re.fullmatch("[a-f0-9]{64}", generation)
            or generation == "0" * 64
            or generation in generations
        ):
            raise RuntimeError("unexpected storage attachment generation")
        port = current
        generations.add(generation)
    print("Quarantined same-port USB replacement verified", expected["selector"])
