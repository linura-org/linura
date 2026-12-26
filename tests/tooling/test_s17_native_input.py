"""Private QMP component tests, not native session/authentication evidence."""

from __future__ import annotations

import importlib.util
from collections import deque
import json
import os
from pathlib import Path
import socket
import secrets
import tempfile
import threading
import subprocess
import time
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "s17_native_input", ROOT / "qualification/v010/session-security/native_input.py"
)
assert spec and spec.loader
native_input = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native_input)


class QmpServer:
    def __init__(self, root: Path, reply=None, greeting=None):
        self.path = root / "qmp.sock"
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(str(self.path))
        self.path.chmod(0o600)
        self.socket.listen(1)
        self.socket.settimeout(3)
        self.requests = []
        self.errors = []
        self.reply = reply
        self.greeting = greeting or b'{"QMP":{"version":{},"capabilities":[]}}\n'
        self.worker = threading.Thread(target=self.run)
        self.worker.start()

    def run(self):
        try:
            connection, _ = self.socket.accept()
            with connection:
                connection.settimeout(3)
                connection.sendall(self.greeting)
                with connection.makefile("rb") as reader:
                    while wire := reader.readline(16385):
                        request = json.loads(wire)
                        self.requests.append(request)
                        if self.reply is not None:
                            response = self.reply(request)
                        else:
                            result = (
                                {"running": True, "status": "running"}
                                if request["execute"] == "query-status"
                                else {}
                            )
                            response = (
                                json.dumps(
                                    {"return": result, "id": request["id"]}
                                ).encode()
                                + b"\n"
                            )
                        connection.sendall(response)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as error:
            self.errors.append(type(error).__name__)

    def close(self):
        self.worker.join(4)
        self.socket.close()
        if self.worker.is_alive() or self.errors:
            raise AssertionError("component QMP server failed")


class NativeInputTests(unittest.TestCase):
    def test_storage_hotplug_requires_a_fixed_sequence_on_the_pinned_peer(self):
        guest = Mock(pid=os.getpid())
        guest.poll.return_value = None
        with tempfile.TemporaryDirectory() as root:
            for pinned, lost in ((False, False), (True, False), (True, True)):
                server = QmpServer(Path(root))
                try:
                    with native_input.NativeInput(
                        server.path, expected_pid=guest.pid if pinned else None
                    ) as controller:
                        with self.assertRaises(RuntimeError):
                            controller._request("device_add")
                        if pinned and not lost:
                            for _ in range(4):
                                controller.advance_storage(guest)
                            requests = server.requests[2:]
                            self.assertEqual(
                                [r["execute"] for r in requests],
                                ["device_add", "device_del"] * 2,
                            )
                            self.assertEqual(
                                requests[0]["arguments"],
                                dict(
                                    driver="usb-storage",
                                    id="linura-s21-probe",
                                    bus="linura-s21-storage-usb.0",
                                    port="1",
                                    drive="linura-s21-ext4",
                                    serial="LINURA-S21-4",
                                    removable=True,
                                ),
                            )
                            self.assertEqual(
                                requests[1]["arguments"], dict(id="linura-s21-probe")
                            )
                        elif lost:
                            server.reply = lambda req: (
                                b'{"id":3,"return":{"unknown":true}}\n'
                            )
                            with self.assertRaises(RuntimeError):
                                controller.advance_storage(guest)
                        with self.assertRaises(RuntimeError):
                            controller.advance_storage(guest)
                        self.assertEqual(
                            len(server.requests), (3 if lost else 6) if pinned else 2
                        )
                finally:
                    server.close()
                    server.path.unlink()

    def test_s21_reset_requires_pinned_vm_and_exact_host_event(self):
        for kind in (False, 0, True):

            def reply(request):
                method = request["execute"]
                result = (
                    {"running": True, "status": "running"}
                    if method == "query-status"
                    else {}
                )
                ack = {"id": request["id"], "return": result}
                if method != "system_reset":
                    return json.dumps(ack).encode() + b"\n"
                event = {
                    "event": "RESET",
                    "data": {"guest": kind, "reason": "host-qmp-system-reset"},
                    "timestamp": {"seconds": 1, "microseconds": 1},
                }
                return (
                    b"\n".join(json.dumps(row).encode() for row in (event, ack)) + b"\n"
                )

            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as root:
                running = QmpServer(Path(root), reply=reply)
                console = Mock(pid=os.getpid())
                try:
                    with native_input.NativeInput(
                        running.path, expected_pid=os.getpid()
                    ) as client:
                        with self.assertRaisesRegex(
                            RuntimeError, "no pinned disposable"
                        ):
                            client.reset_disposable_display(
                                Mock(pid=os.getpid() + 1), time.monotonic() + 2
                            )
                        if kind is False:
                            client.reset_disposable_display(
                                console, time.monotonic() + 2
                            )
                            console.require_current.assert_called_once()
                        else:
                            with self.assertRaisesRegex(
                                RuntimeError, "required guest event"
                            ):
                                client.reset_disposable_display(
                                    console, time.monotonic() + 2
                                )
                            console.require_current.assert_not_called()
                        with self.assertRaisesRegex(RuntimeError, "budget"):
                            client.reset_disposable_display(
                                console, time.monotonic() + 2
                            )
                    self.assertEqual(
                        [row["execute"] for row in running.requests].count(
                            "system_reset"
                        ),
                        1,
                    )
                finally:
                    running.close()

    def test_pinned_qmp_peer_rejects_other_process_before_input(self):
        with tempfile.TemporaryDirectory() as root:
            server = QmpServer(Path(root))
            try:
                with self.assertRaisesRegex(RuntimeError, "initialization failed"):
                    native_input.NativeInput(server.path, expected_pid=os.getpid() + 1)
            finally:
                server.close()
            self.assertEqual(server.requests, [])

    def test_response_fits_a_bounded_guest_queue_and_does_not_submit_after_denial(self):
        # QMP success does not mean the guest consumed the scan codes. Model
        # the documented 16-byte PS/2 queue, with no drain between burst calls.
        for refuse_at in (None, 7):
            clock = [0.0]
            queue_state = [0.0, 0]
            accepted = []
            dropped = []

            def reply(request):
                result = (
                    {"running": True, "status": "running"}
                    if request["execute"] == "query-status"
                    else {}
                )
                if request["execute"] == "input-send-event":
                    if refuse_at is not None and len(accepted) == refuse_at:
                        return (
                            json.dumps({"error": {}, "id": request["id"]}).encode()
                            + b"\n"
                        )
                    if clock[0] - queue_state[0] >= 0.04:
                        queue_state[1] = 0
                        queue_state[0] = clock[0]
                    events = request["arguments"]["events"]
                    key = events[0]["data"]["key"]["data"]
                    if queue_state[1] + len(events) > 16:
                        dropped.append(key)
                    else:
                        accepted.append(key)
                        queue_state[1] += len(events)
                return (
                    json.dumps({"return": result, "id": request["id"]}).encode() + b"\n"
                )

            with tempfile.TemporaryDirectory(dir="/tmp") as directory:
                server = QmpServer(Path(directory), reply=reply)
                try:
                    with (
                        native_input.NativeInput(server.path) as client,
                        patch.object(
                            native_input.time,
                            "sleep",
                            side_effect=lambda seconds: clock.__setitem__(
                                0, clock[0] + seconds
                            ),
                        ),
                    ):
                        response = secrets.token_hex(12)
                        if refuse_at is None:
                            client.response(response)
                            self.assertTrue(
                                accepted == [*response, "ret"],
                                "hardware input order or shape differs",
                            )
                            self.assertGreaterEqual(clock[0], 1)
                            self.assertLess(clock[0], 2)
                        else:
                            with self.assertRaises(RuntimeError):
                                client.response(response)
                            self.assertEqual(len(accepted), refuse_at)
                            self.assertTrue(
                                "ret" not in accepted, "denied input still submitted"
                            )
                        self.assertTrue(not dropped, "guest input queue overflowed")
                finally:
                    server.close()

    def test_termination_requires_guest_event_not_disconnect_host_action_or_type_alias(
        self,
    ):
        client = object.__new__(native_input.NativeInput)
        client._events = deque()
        client._request = Mock()
        for purpose, event, reason in (
            ("reboot", "RESET", "guest-reset"),
            ("power-off", "SHUTDOWN", "guest-shutdown"),
        ):
            sample = {
                "event": event,
                "data": {"guest": True, "reason": reason},
                "timestamp": {"seconds": 1, "microseconds": 0},
            }
            client._read = Mock(return_value=sample)
            client.wait_guest_termination(purpose)
            client._request.assert_not_called()
            for wrong in (
                sample | {"data": {"guest": False, "reason": reason}},
                sample | {"data": {"guest": 1, "reason": reason}},
                sample | {"data": {"guest": True, "reason": "host-signal"}},
                sample | {"event": "WATCHDOG"},
                sample | {"id": 1},
            ):
                client._read = Mock(return_value=wrong)
                with self.subTest(purpose=purpose), self.assertRaises(RuntimeError):
                    client.wait_guest_termination(purpose)
            client._read = Mock(side_effect=RuntimeError("disconnected"))
            with self.assertRaises(RuntimeError):
                client.wait_guest_termination(purpose)
        for purpose, budget in (
            ("suspend", 80),
            ("reboot", True),
            ("reboot", 81),
            ("power-off", 0),
        ):
            client._read = Mock()
            with self.assertRaises(RuntimeError):
                client.wait_guest_termination(purpose, budget)
            client._read.assert_not_called()
        client._read = Mock(return_value={"event": "STOP"})
        with self.assertRaises(RuntimeError):
            client.wait_guest_termination("power-off")
        self.assertEqual(client._read.call_count, 32)
        client._read = Mock()
        with (
            patch.object(native_input.time, "monotonic", side_effect=[0, 81]),
            self.assertRaises(RuntimeError),
        ):
            client.wait_guest_termination("reboot")
        client._read.assert_not_called()

    def test_termination_event_before_input_ack_is_retained_and_validated(self):
        for purpose, event, reason in (
            ("reboot", "RESET", "guest-reset"),
            ("power-off", "SHUTDOWN", "guest-shutdown"),
        ):
            for guest in (True, False):

                def reply(request):
                    result = (
                        {"running": True, "status": "running"}
                        if request["execute"] == "query-status"
                        else {}
                    )
                    acknowledgement = {"id": request["id"], "return": result}
                    values = [acknowledgement]
                    if request["execute"] == "input-send-event":
                        values.insert(
                            0,
                            {
                                "event": event,
                                "data": {"guest": guest, "reason": reason},
                                "timestamp": {"seconds": 1, "microseconds": 0},
                            },
                        )
                    return b"".join(
                        json.dumps(value).encode() + b"\n" for value in values
                    )

                with (
                    self.subTest(purpose=purpose, guest=guest),
                    tempfile.TemporaryDirectory(dir="/tmp") as directory,
                ):
                    server = QmpServer(Path(directory), reply=reply)
                    try:
                        with native_input.NativeInput(server.path) as client:
                            client.key("ret")
                            self.assertEqual(len(client._events), 1)
                            if guest:
                                client.wait_guest_termination(purpose)
                            else:
                                with self.assertRaises(RuntimeError):
                                    client.wait_guest_termination(purpose)
                            self.assertEqual(len(client._events), 0)
                    finally:
                        server.close()

    def test_pending_events_are_bounded_across_command_replies(self):
        def reply(request):
            result = (
                {"running": True, "status": "running"}
                if request["execute"] == "query-status"
                else {}
            )
            event = (
                b'{"event":"STOP"}\n'
                if request["execute"] == "input-send-event"
                else b""
            )
            return (
                event
                + json.dumps({"id": request["id"], "return": result}).encode()
                + b"\n"
            )

        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            server = QmpServer(Path(directory), reply=reply)
            try:
                with native_input.NativeInput(server.path) as client:
                    for _ in range(32):
                        client.key("ret")
                    with self.assertRaisesRegex(RuntimeError, "event budget exceeded"):
                        client.key("ret")
                    self.assertEqual(len(client._events), 32)
            finally:
                server.close()

    def test_vm_qmp_is_opt_in_and_never_accepts_public_reused_or_remote_paths(self):
        launcher = ROOT / "qualification/v010/shell-runtime/start-vm.sh"
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            root = Path(directory)
            (root / "image.qcow2").touch()
            (root / "seed.img").touch()
            source_root = root / "source"
            storage_tool = source_root / "tools/development_storage.py"
            storage_tool.parent.mkdir(parents=True)
            storage_tool.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "if 'vm' not in sys.argv:\n"
                "    raise SystemExit(2)\n"
                f"print({str(root)!r})\n",
                encoding="ascii",
            )
            stub = root / "qemu-system-x86_64"
            stub.write_text("#!/bin/bash\nprintf '%s\\n' \"$@\"\n", encoding="ascii")
            stub.chmod(0o700)
            base = [
                "bash",
                str(launcher),
                "--image",
                str(root / "image.qcow2"),
                "--seed",
                str(root / "seed.img"),
                "--nic-mac",
                "52:54:00:12:34:56",
                "--source-root",
                str(source_root),
                "--run-id",
                "s17-native-input-test",
            ]
            environment = dict(os.environ, PATH=f"{root}:/usr/bin:/bin")

            def launch(*extra):
                return subprocess.run(
                    base + list(extra),
                    env=environment,
                    text=True,
                    capture_output=True,
                    timeout=5,
                    check=False,
                )

            ordinary = launch()
            self.assertEqual(ordinary.returncode, 0, ordinary.stderr)
            self.assertNotIn("-qmp", ordinary.stdout)
            private = root / "qmp.sock"
            active = launch("--qmp-socket", str(private))
            self.assertEqual(active.returncode, 0, active.stderr)
            self.assertIn(f"unix:{private},server=on,wait=off", active.stdout)
            self.assertIn("usb-tablet,bus=linura-s17-input-usb.0", active.stdout)
            self.assertNotIn("usb-storage", active.stdout)
            self.assertNotIn("linura-s21-storage-usb", active.stdout)
            self.assertNotEqual(launch("--storage-inventory").returncode, 0)
            probe = launch("--storage-inventory", "--qmp-socket", str(private))
            self.assertEqual(probe.returncode, 0, probe.stderr)
            self.assertIn(
                "driver=null-co,node-name=linura-s21-blank,size=67108864,read-zeroes=on",
                probe.stdout,
            )
            self.assertIn("usb-tablet,bus=linura-s17-input-usb.0", probe.stdout)
            self.assertNotIn("usb-storage,bus=linura-s17-input-usb", probe.stdout)
            self.assertEqual(
                probe.stdout.count("qemu-xhci,id=linura-s21-storage-usb"), 1
            )
            self.assertIn(
                "usb-storage,bus=linura-s21-storage-usb.0,drive=linura-s21-blank,serial=LINURA-S21-4,removable=on",
                probe.stdout,
            )
            formatter = root / "mkfs.ext4"
            formatter.write_text(
                '#!/bin/bash\n[[ "$*" == "-q -L LINURA261 /proc/self/fd/"* && '
                '$(stat -Lc "%s" "$4") == 67108864 ]]\n',
                encoding="ascii",
            )
            formatter.chmod(0o700)
            managed = launch("--managed-storage", "--qmp-socket", str(private))
            self.assertEqual(managed.returncode, 0, managed.stderr)
            self.assertIn("virtio-tablet-pci", managed.stdout)
            self.assertNotIn("usb-tablet", managed.stdout)
            self.assertNotIn("usb-storage,", managed.stdout)
            self.assertIn("node-name=linura-s21-ext4,read-only=on", managed.stdout)
            self.assertFalse(list(root.glob("s21-probe.*")))
            self.assertNotEqual(launch("--managed-storage").returncode, 0)
            for other in ("--storage-inventory", "--persistent"):
                self.assertNotEqual(
                    launch(
                        "--managed-storage", other, "--qmp-socket", str(private)
                    ).returncode,
                    0,
                )

            for value in (
                "tcp:127.0.0.1:9000",
                "relative.sock",
                f"{root}/bad,server=off",
                f"{root}/bad\npath",
            ):
                with self.subTest(value=value):
                    self.assertEqual(launch("--qmp-socket", value).returncode, 2)
            private.touch()
            self.assertEqual(launch("--qmp-socket", str(private)).returncode, 2)
            root.chmod(0o755)
            self.assertEqual(
                launch("--qmp-socket", str(root / "unused.sock")).returncode, 2
            )
            root.chmod(0o700)

    def test_real_local_wire_only_allows_fixed_hardware_input(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            root = Path(directory)
            server = QmpServer(root)
            try:
                with native_input.NativeInput(server.path) as client:
                    client.key("ret")
                    client.click(1200, 2000)
                    count = len(server.requests)
                    for key in (
                        "return",
                        "shift-a",
                        "cmd",
                        "a\n",
                        "secret-value",
                        "",
                        "F1",
                    ):
                        with self.subTest(key=key), self.assertRaises(RuntimeError):
                            client.key(key)
                    for x, y in ((-1, 0), (0, 32768), (True, 0), (0, 1.5)):
                        with self.subTest(x=x, y=y), self.assertRaises(RuntimeError):
                            client.click(x, y)
                    for method in (
                        "human-monitor-command",
                        "guest-exec",
                        "system_reset",
                        "quit",
                    ):
                        with (
                            self.subTest(method=method),
                            self.assertRaises(RuntimeError),
                        ):
                            client._request(method)
                    with self.assertRaises(RuntimeError):
                        client.response("not-a-credential-fixture")
                    self.assertEqual(len(server.requests), count)
                self.assertEqual(
                    [item["execute"] for item in server.requests],
                    [
                        "qmp_capabilities",
                        "query-status",
                        "input-send-event",
                        "input-send-event",
                    ],
                )
                events = server.requests[2]["arguments"]["events"]
                self.assertEqual(
                    [event["data"]["down"] for event in events], [True, False]
                )
                self.assertEqual(
                    [
                        event["type"]
                        for event in server.requests[3]["arguments"]["events"]
                    ],
                    ["abs", "abs", "btn", "btn"],
                )
            finally:
                server.close()

    def test_hardware_input_rejects_nonempty_qmp_ack_and_stops_further_events(self):
        # A QMP reply with a matching id is not proof of a successful hardware
        # dispatch unless its return object matches the fixed QMP method.
        # In particular, a rejected response must never continue to Enter.
        for acknowledgement in (
            None,
            [],
            True,
            0,
            {"queued": True},
            "untrusted-wire-marker",
        ):
            for action in ("key", "click", "response"):

                def reply(request):
                    result = (
                        {"running": True, "status": "running"}
                        if request["execute"] == "query-status"
                        else acknowledgement
                        if request["execute"] == "input-send-event"
                        else {}
                    )
                    return (
                        json.dumps({"id": request["id"], "return": result}).encode()
                        + b"\n"
                    )

                with (
                    self.subTest(acknowledgement=acknowledgement, action=action),
                    tempfile.TemporaryDirectory(dir="/tmp") as directory,
                ):
                    server = QmpServer(Path(directory), reply=reply)
                    try:
                        with native_input.NativeInput(server.path) as client:
                            with self.assertRaisesRegex(
                                RuntimeError,
                                "native input QMP hardware acknowledgement is malformed",
                            ) as caught:
                                if action == "key":
                                    client.key("ret")
                                elif action == "click":
                                    client.click(1200, 2000)
                                else:
                                    client.response("a" * 24)
                            self.assertNotIn(
                                "untrusted-wire-marker", str(caught.exception)
                            )
                    finally:
                        server.close()
                    self.assertEqual(
                        [request["execute"] for request in server.requests],
                        ["qmp_capabilities", "query-status", "input-send-event"],
                    )

    def test_suspend_wake_requires_supported_machine_and_independent_suspended_state(
        self,
    ):
        client = object.__new__(native_input.NativeInput)
        client._request = Mock(
            side_effect=[
                {"wakeup-suspend-support": True},
                {"running": True, "status": "running"},
                {"running": False, "status": "suspended"},
                {},
                {"running": False, "status": "suspended"},
                {"running": True, "status": "running"},
            ]
        )
        with patch.object(native_input.time, "sleep"):
            client.wait_suspended_and_wake()
        self.assertEqual(
            [call.args[0] for call in client._request.call_args_list],
            [
                "query-current-machine",
                "query-status",
                "query-status",
                "system_wakeup",
                "query-status",
                "query-status",
            ],
        )
        for machine in (
            {},
            {"wakeup-suspend-support": False},
            {"wakeup-suspend-support": 1},
            [],
        ):
            client._request = Mock(return_value=machine)
            with self.subTest(machine=machine), self.assertRaises(RuntimeError):
                client.wait_suspended_and_wake()
            self.assertEqual(client._request.call_count, 1)

    def test_suspend_wake_rejects_unknown_status_bad_ack_and_expired_original_budget(
        self,
    ):
        client = object.__new__(native_input.NativeInput)
        for status in (
            {},
            {"running": False, "status": "paused"},
            {"running": True, "status": "suspended"},
            {"running": 0, "status": "suspended"},
            {"running": False, "status": "shutdown"},
        ):
            client._request = Mock(
                side_effect=[{"wakeup-suspend-support": True}, status]
            )
            with self.assertRaises(RuntimeError):
                client.wait_suspended_and_wake()
            self.assertNotIn(
                "system_wakeup",
                [call.args[0] for call in client._request.call_args_list],
            )
        client._request = Mock(
            side_effect=[
                {"wakeup-suspend-support": True},
                {"running": False, "status": "suspended"},
                {"acknowledged": True},
            ]
        )
        with self.assertRaises(RuntimeError):
            client.wait_suspended_and_wake()
        self.assertEqual(
            [call.args[0] for call in client._request.call_args_list].count(
                "system_wakeup"
            ),
            1,
        )
        client._request = Mock(return_value={"wakeup-suspend-support": True})
        with (
            patch.object(native_input.time, "monotonic", side_effect=[0, 81]),
            self.assertRaises(RuntimeError),
        ):
            client.wait_suspended_and_wake()
        self.assertEqual(client._request.call_count, 1)
        for budget in (0, -1, 81, True, 1.5):
            client._request = Mock()
            with self.assertRaises(RuntimeError):
                client.wait_suspended_and_wake(budget)
            client._request.assert_not_called()
        client._request = Mock(
            side_effect=[
                {"wakeup-suspend-support": True},
                {"running": False, "status": "suspended"},
            ]
        )
        with (
            patch.object(native_input.time, "monotonic", side_effect=[0, 1, 81]),
            self.assertRaises(RuntimeError),
        ):
            client.wait_suspended_and_wake()
        self.assertNotIn(
            "system_wakeup", [call.args[0] for call in client._request.call_args_list]
        )

    def test_untrusted_socket_and_parent_are_rejected_before_connection(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            root = Path(directory)
            ordinary = root / "ordinary"
            ordinary.touch()
            for path in (ordinary, root / "missing", Path("relative.sock")):
                with self.subTest(path=path), self.assertRaises(RuntimeError):
                    native_input.validate_socket(path)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                path = root / "qmp.sock"
                server.bind(str(path))
                path.chmod(0o600)
                native_input.validate_socket(path)
                path.chmod(0o660)
                with self.assertRaises(RuntimeError):
                    native_input.validate_socket(path)
                path.chmod(0o600)
                root.chmod(0o755)
                with self.assertRaises(RuntimeError):
                    native_input.validate_socket(path)
                root.chmod(0o700)
                link = root / "link"
                link.symlink_to(path)
                with self.assertRaises(RuntimeError):
                    native_input.validate_socket(link)

    def test_malformed_error_mismatched_and_flooded_replies_fail_without_wire_diagnostics(
        self,
    ):
        replies = (
            b'{"id":1,"error":{"desc":"untrusted-wire-marker"}}\n',
            b'{"id":999,"return":{}}\n',
            b'{"id":true,"return":{}}\n',
            b'{"id":1,"id":1,"return":{}}\n',
            b"[]\n",
            b"x" * 16385,
            b'{"event":"STOP"}\n' * 33,
        )
        for reply in replies:
            with (
                self.subTest(reply_length=len(reply)),
                tempfile.TemporaryDirectory(dir="/tmp") as directory,
            ):
                server = QmpServer(Path(directory), reply=lambda _: reply)
                try:
                    with self.assertRaisesRegex(
                        RuntimeError, "native input QMP initialization failed"
                    ) as caught:
                        native_input.NativeInput(server.path)
                    self.assertNotIn("untrusted-wire-marker", str(caught.exception))
                finally:
                    server.close()

    def test_stopped_vm_is_not_native_input_readiness(self):
        def reply(request):
            result = (
                {"running": False, "status": "paused"}
                if request["execute"] == "query-status"
                else {}
            )
            return json.dumps({"id": request["id"], "return": result}).encode() + b"\n"

        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            server = QmpServer(Path(directory), reply=reply)
            try:
                with self.assertRaises(RuntimeError):
                    native_input.NativeInput(server.path)
            finally:
                server.close()


if __name__ == "__main__":
    unittest.main()
