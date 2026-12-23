"""Connector-control component refusals, never real compositor acceptance."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
import subprocess
from unittest.mock import MagicMock, mock_open, patch


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "s21_display_console",
    ROOT / "qualification/v010/session-security/display_console.py",
)
assert spec and spec.loader
console = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = console
spec.loader.exec_module(console)


class DisplayConsoleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.parent = Path(self.temporary.name)
        self.path = self.parent / "display.sock"
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.socket.close)
        self.socket.bind(str(self.path))
        self.path.chmod(0o600)
        self.requests = []
        self.changed: dict[str | tuple[int, str], str] = {}
        self.owner = ":1.1"
        self.pid = os.getpid()
        self.identity = (self.pid, 42, "component-fixture-only")
        self.patch_identity = patch.object(
            console, "_process_identity", return_value=self.identity
        )
        self.identity_mock = self.patch_identity.start()
        self.addCleanup(self.patch_identity.stop)
        self.patch_call = patch.object(console, "bounded_command", side_effect=self.bus)
        self.patch_call.start()
        self.addCleanup(self.patch_call.stop)

        readers = patch.object(console, "_IdentityReader")
        self.readers = readers.start()
        self.addCleanup(readers.stop)
        self.readers.return_value.query.side_effect = self.query

    def query(self, method, owner, deadline):
        self.assertGreater(deadline, time.monotonic())
        self.readers.assert_called_with(
            self.path, (self.path.stat().st_dev, self.path.stat().st_ino)
        )
        if method != "GetNameOwner":
            self.assertEqual(owner, self.owner)
        self.requests.append([method, owner])
        values = {
            "GetNameOwner": self.owner,
            "GetConnectionUnixProcessID": str(self.pid),
            "GetConnectionUnixUser": str(os.getuid()),
        }
        return self.changed.get(method, values[method])

    def bus(self, arguments, deadline):
        self.assertGreater(deadline, time.monotonic())
        self.assertEqual(
            arguments[:4],
            [
                "/usr/bin/busctl",
                f"--address=unix:path={self.path}",
                "--timeout=1",
                "--no-pager",
            ],
        )
        request = arguments[4:]
        self.requests.append(request)
        if request[0] == "get-property":
            _, owner, path, interface, name = request
            self.assertEqual(owner, self.owner)
            if name == "ConsoleIDs":
                self.assertEqual(path, "/org/qemu/Display1/VM")
                self.assertEqual(interface, "org.qemu.Display1.VM")
                return self.changed.get(name, "au 2 0 1")
            self.assertEqual(interface, "org.qemu.Display1.Console")
            index = int(path[-1])
            self.assertIn(index, (0, 1))
            values = {
                "Head": f"u {index}",
                "Type": 's "Graphic"',
                "DeviceAddress": 's "pci/0000/01.0"',
            }
            return self.changed.get((index, name), values[name])
        self.assertEqual(request[0], "call")
        self.assertEqual(request[4], "SetUIInfo")
        return self.changed.get("SetUIInfo", "")

    def test_binds_observation_route_to_disposable_kvm_launch(self):
        arguments = [
            "/usr/bin/qemu-system-x86_64",
            "-machine",
            "q35,accel=kvm",
            "-snapshot",
            "-smp",
            "4",
            "-m",
            "6144",
            "-display",
            f"dbus,addr=unix:path={self.path},gl=off",
            "-nic",
            "user,model=virtio-net-pci,mac=52:54:00:11:22:33,hostfwd=tcp:127.0.0.1:2223-:22",
        ]
        wire = ("\0".join(arguments) + "\0").encode()
        with console.DisplayConsole(self.path, self.pid) as control:
            with patch.object(Path, "open", mock_open(read_data=wire)) as reader:
                control.require_disposable_launch(time.monotonic() + 2)
                reader.assert_called_once_with("rb")
            for invalid in (
                wire.replace(b"-snapshot\0", b""),
                wire.replace(b"q35,accel=kvm", b"q35,accel=tcg"),
                wire.replace(b"127.0.0.1:2223", b"0.0.0.0:2223"),
                wire.replace(b"127.0.0.1:2223", b"127.0.0.1:2230"),
                wire + b"-snapshot\0",
                wire[:-1],
            ):
                with (
                    patch.object(Path, "open", mock_open(read_data=invalid)),
                    self.assertRaisesRegex(RuntimeError, "disposable KVM guest"),
                ):
                    control.require_disposable_launch(time.monotonic() + 2)
        self.assertFalse(
            any(request[4:5] == ["SetUIInfo"] for request in self.requests)
        )

    def test_two_real_head_commands_have_no_guest_command_or_acceptance_result(self):
        with console.DisplayConsole(self.path, self.pid) as control:
            self.assertIsNone(control.change("connect-both"))
            self.assertIsNone(control.change("disconnect-secondary"))
            self.assertIsNone(control.change("reconnect-secondary"))
            mutations = [
                request
                for request in self.requests
                if request[0] == "call" and request[4] == "SetUIInfo"
            ]
            self.assertEqual(len(mutations), 4)
            for request, head in zip(mutations, (0, 1, 1, 1), strict=True):
                self.assertEqual(
                    request[:6],
                    [
                        "call",
                        ":1.1",
                        f"{console.DISPLAY}/Console_{head}",
                        console.CONSOLE,
                        "SetUIInfo",
                        "qqiiuu",
                    ],
                )
            self.assertEqual(mutations[0][6:], ["340", "190", "0", "0", "1280", "720"])
            self.assertEqual(
                mutations[1][6:], ["340", "190", "1280", "0", "1280", "720"]
            )
            self.assertEqual(mutations[2][6:], ["0"] * 6)
        self.assertEqual(control.process, -1)
        with self.assertRaises(RuntimeError):
            control.change("connect-both")

    def test_incomplete_duplicate_or_unrelated_console_inventory_refuses(self):
        for key, value in (
            ("ConsoleIDs", "au 1 0"),
            ("ConsoleIDs", "au 2 0 0"),
            ("ConsoleIDs", "au 3 0 1 2"),
            ((1, "Head"), "u 0"),
            ((0, "Type"), 's "Text"'),
            ((1, "DeviceAddress"), 's "pci/0000/02.0"'),
            ((1, "DeviceAddress"), 's "remote:display"'),
        ):
            with self.subTest(key=key, value=value):
                self.changed = {key: value}
                with self.assertRaises(RuntimeError):
                    console.DisplayConsole(self.path, self.pid)
                self.assertFalse(
                    any("SetUIInfo" in request for request in self.requests)
                )

    def test_actual_qemu_owner_identity_is_required_before_any_device_effect(self):
        for key, value in (
            ("GetNameOwner", "org.qemu"),
            ("GetConnectionUnixProcessID", str(self.pid + 1)),
            ("GetConnectionUnixUser", str(os.getuid() + 1)),
        ):
            with self.subTest(key=key):
                self.changed = {key: value}
                with self.assertRaises(RuntimeError):
                    console.DisplayConsole(self.path, self.pid)
        for pid in (True, 0, -1, 0x80000000, "42"):
            with self.subTest(pid=pid), self.assertRaises(RuntimeError):
                console.DisplayConsole(self.path, pid)
        self.assertFalse(any("SetUIInfo" in request for request in self.requests))

    def test_console_reuses_one_thread_but_rechecks_both_credentials_every_time(self):
        threads = []
        with console.DisplayConsole(self.path, self.pid) as control:
            query = control._bus

            def observe(method, *, deadline):
                if method == "GetConnectionUnixProcessID":
                    threads.append(threading.current_thread())
                return query(method, deadline=deadline)

            self.requests.clear()
            deadline = time.monotonic() + 2
            with patch.object(control, "_bus", side_effect=observe):
                for _ in range(13):
                    control.require_current(deadline)
                self.assertEqual(len(self.requests), 39)
                self.assertEqual(len(threads), 13)
                self.assertEqual(len(set(threads)), 1)
                self.assertIsNot(threads[0], threading.current_thread())
                self.changed["GetConnectionUnixUser"] = str(os.getuid() + 1)
                with self.assertRaisesRegex(RuntimeError, "bus owner changed"):
                    control.require_current(deadline)
                self.assertEqual(len(self.requests), 42)
        self.assertFalse(threads[0].is_alive())

    def test_lost_ack_drift_or_owner_replacement_is_terminal_without_retry(self):
        for key, value in (
            ("SetUIInfo", "unexpected acknowledgement"),
            ((1, "Head"), "u 0"),
            ("GetNameOwner", ":1.2"),
            ("GetConnectionUnixProcessID", str(self.pid + 1)),
        ):
            with (
                self.subTest(key=key),
                console.DisplayConsole(self.path, self.pid) as control,
            ):
                self.changed = {key: value}
                with self.assertRaises(RuntimeError):
                    control.change("disconnect-secondary")
                previous = len(self.requests)
                self.changed = {}
                with self.assertRaises(RuntimeError):
                    control.change("disconnect-secondary")
                self.assertEqual(len(self.requests), previous)

    def test_process_or_socket_replacement_refuses_without_effect(self):
        with console.DisplayConsole(self.path, self.pid) as control:
            self.identity_mock.return_value = (self.pid, 43, "replacement")
            with self.assertRaises(RuntimeError):
                control.change("connect-both")
        self.identity_mock.return_value = self.identity
        with console.DisplayConsole(self.path, self.pid) as control:
            self.path.chmod(0o666)
            with self.assertRaises(RuntimeError):
                control.change("connect-both")
        self.assertFalse(any("SetUIInfo" in request for request in self.requests))

    def test_same_permission_socket_substitution_is_not_a_reconnection(self):
        with console.DisplayConsole(self.path, self.pid) as control:
            self.path.unlink()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as replacement:
                replacement.bind(str(self.path))
                self.path.chmod(0o600)
                with self.assertRaises(RuntimeError):
                    control.change("connect-both")
                self.assertTrue(control.poisoned)
        self.assertFalse(any("SetUIInfo" in request for request in self.requests))

    def test_closed_action_set_and_lifetime_budget_refuse_without_a_bus_call(self):
        with console.DisplayConsole(self.path, self.pid) as control:
            previous = len(self.requests)
            for action in ("shell", "SetUIInfo", "connect-primary", ""):
                with self.assertRaises(RuntimeError):
                    control.change(action)
            control.actions = console.MAX_ACTIONS
            with self.assertRaises(RuntimeError):
                control.change("connect-both")
            self.assertEqual(len(self.requests), previous)

    def test_socket_guard_denies_nonprivate_parent_symlink_and_non_socket(self):
        console.validate_socket(self.path)
        self.parent.chmod(0o755)
        with self.assertRaises(RuntimeError):
            console.validate_socket(self.path)
        self.parent.chmod(0o700)
        alias = self.parent / "alias.sock"
        alias.symlink_to(self.path)
        with self.assertRaises(RuntimeError):
            console.validate_socket(alias)
        regular = self.parent / "regular.sock"
        regular.write_bytes(b"not a socket")
        for path in (
            regular,
            Path("display.sock"),
            self.parent / "missing",
            self.parent / "bad,address",
        ):
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                console.validate_socket(path)

    def test_bus_typed_parsers_deny_escape_overflow_and_noncanonical_values(self):
        for text in ('s "\\x31"', 's "one" trailing', "u 1", 's ""', 's "line\nbreak"'):
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                console._string(text)
        for text in ("u -1", "u 01", "u 4294967296", "t 1", "u true", "u 1 trailing"):
            with self.subTest(text=text), self.assertRaises(RuntimeError):
                console._unsigned(text)

    def test_identity_refuses_wrong_types_noncanonical_and_extra_values(self):
        with console.DisplayConsole(self.path, self.pid) as control:
            for method, malformed in (
                (
                    "GetNameOwner",
                    ("1", ":1.01", ":1.1 ", ":1.1\n", ":1.1:1.1", "org.qemu"),
                ),
                (
                    "GetConnectionUnixUser",
                    (":1.1", "int32 1", "-1", "01", "4294967296", "1\n2"),
                ),
            ):
                for value in malformed:
                    self.changed = {method: value}
                    with self.subTest(value=value), self.assertRaises(RuntimeError):
                        control._bus(method, deadline=time.monotonic() + 2)
            launch = self.readers.return_value.query
            launch.reset_mock()
            with self.assertRaisesRegex(RuntimeError, "unsupported"):
                control._bus("RequestName", deadline=time.monotonic() + 2)
            control.owner = "org.qemu"
            with self.assertRaisesRegex(RuntimeError, "unsupported"):
                control._bus(
                    "GetConnectionUnixProcessID", deadline=time.monotonic() + 2
                )
            launch.assert_not_called()

    def test_startup_never_leaves_a_reader_or_falls_back_to_another_transport(self):
        first = MagicMock()
        self.readers.side_effect = [first, OSError()]
        with self.assertRaises(OSError):
            console.DisplayConsole(self.path, self.pid)
        first.close.assert_called_once_with()
        self.assertFalse(self.requests)


class TypedBusTests(unittest.TestCase):
    def setUp(self):
        self.lib = lib = MagicMock()
        self.path = Path("/private/display.sock")
        lib.dbus_connection_open_private.return_value = 1
        lib.dbus_bus_get_unique_name.return_value = b":1.42"
        lib.dbus_message_new_method_call.return_value = 2
        lib.dbus_connection_send_with_reply_and_block.return_value = 3
        lib.dbus_message_get_type.return_value = 2
        lib.dbus_message_get_sender.return_value = b"org.freedesktop.DBus"
        lib.dbus_message_get_destination.return_value = b":1.42"
        lib.dbus_message_get_serial.side_effect = lambda pointer: pointer
        lib.dbus_message_get_reply_serial.return_value = 2
        lib.dbus_message_get_signature.return_value = b"s"
        lib.dbus_message_contains_unix_fds.return_value = False
        self.value = b":1.1"

        def unpack(message, error, signature, output, end):
            self.assertEqual(
                (message, error, signature, end),
                (3, None, ord(lib.dbus_message_get_signature.return_value), 0),
            )
            output._obj.value = self.value
            return True

        lib.dbus_message_get_args.side_effect = unpack

    def test_fresh_private_hello_one_exact_typed_read_and_close_per_query(self):
        lib = self.lib
        for method in (
            "GetNameOwner",
            "GetConnectionUnixUser",
            "GetConnectionUnixProcessID",
        ):
            lib.reset_mock()
            if method != "GetNameOwner":
                self.value = 123
                lib.dbus_message_get_signature.return_value = b"u"
            reply = console._identity_reply(lib, self.path, method, ":1.1")
            name = method == "GetNameOwner"
            self.assertEqual(reply, b":1.1" if name else b"123")
            lib.dbus_connection_open_private.assert_called_once_with(
                b"unix:path=/private/display.sock", None
            )
            lib.dbus_connection_set_max_message_size.assert_called_once_with(1, 4096)
            lib.dbus_bus_register.assert_called_once_with(1, None)
            lib.dbus_message_new_method_call.assert_called_once_with(
                b"org.freedesktop.DBus",
                b"/org/freedesktop/DBus",
                b"org.freedesktop.DBus",
                method.encode(),
            )
            message, kind, value, end = lib.dbus_message_append_args.call_args.args
            self.assertEqual(
                (message, kind, value._obj.value, end),
                (2, ord("s"), b"org.qemu" if name else b":1.1", 0),
            )
            lib.dbus_connection_send_with_reply_and_block.assert_called_once_with(
                1, 2, 1000, None
            )
            lib.dbus_connection_close.assert_called_once_with(1)
            lib.dbus_connection_unref.assert_called_once_with(1)
            self.assertEqual(lib.dbus_message_unref.call_count, 2)
        lib.reset_mock()
        for method, owner in (
            ("RequestName", ":1.1"),
            ("GetConnectionUnixUser", "org.qemu"),
        ):
            with self.assertRaises(RuntimeError):
                console._identity_reply(lib, self.path, method, owner)
        lib.dbus_connection_open_private.assert_not_called()

    def test_identity_refuses_substituted_headers_types_and_extra_messages(self):
        lib = self.lib
        for function, value in (
            ("dbus_bus_register", False),
            ("dbus_bus_get_unique_name", b":1.1"),
            ("dbus_bus_get_unique_name", b"org.qemu"),
            ("dbus_message_get_type", 3),
            ("dbus_message_get_sender", b":1.7"),
            ("dbus_message_get_destination", b":1.1"),
            ("dbus_message_get_destination", b":1.43"),
            ("dbus_message_get_destination", b"org.qemu"),
            ("dbus_message_get_serial", 4),
            ("dbus_message_get_reply_serial", 3),
            ("dbus_message_get_signature", b"u"),
            ("dbus_message_get_signature", b"ss"),
            ("dbus_message_get_signature", b"s\r"),
            ("dbus_message_contains_unix_fds", True),
            ("dbus_message_get_args", False),
        ):
            lib.reset_mock()
            with (
                self.subTest(function=function, value=value),
                patch.object(lib, function, return_value=value),
                self.assertRaises(RuntimeError),
            ):
                console._identity_reply(lib, self.path, "GetNameOwner", ":1.1")
            lib.dbus_connection_close.assert_called_once_with(1)
            lib.dbus_connection_unref.assert_called_once_with(1)
        for self.value in (b":1.42", b":1.01", b":1.1\n", b"org.qemu", b""):
            with self.subTest(value=self.value), self.assertRaises(RuntimeError):
                console._identity_reply(lib, self.path, "GetNameOwner", "")

    def test_reader_refuses_replayed_or_oversized_packets_and_late_results(self):
        mark = b"x" * 16
        for reply, end in (
            (b"", 1),
            (b"y" * 16 + b":1.1", 1),
            (mark + b"x" * 81, 1),
            (mark + b"\xff", 1),
            (mark + b":1.1", 2),
        ):
            reader = console._IdentityReader.__new__(console._IdentityReader)
            reader.channel = MagicMock()
            reader.process = MagicMock()
            reader.process.poll.return_value = None
            reader.channel.send.side_effect = len
            reader.channel.recv.return_value = reply
            with (
                self.subTest(reply=reply),
                patch.object(console.secrets, "token_bytes", return_value=mark),
                patch.object(console.time, "monotonic", side_effect=[0, 0.5, end]),
                self.assertRaises(RuntimeError),
            ):
                reader.query("GetNameOwner", "", 2)
            self.assertEqual(reader.channel.settimeout.call_args_list[1].args, (1.5,))
            reader.channel.close.assert_called_once()
            reader.process.kill.assert_called_once()
            reader.process.wait.assert_called_once_with(timeout=1)


class BoundedProcessTests(unittest.TestCase):
    def test_stalled_private_bus_reader_is_reaped_without_retry_or_replacement(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stalled,
        ):
            path = Path(directory) / "display.sock"
            stalled.bind(str(path))
            path.chmod(0o600)
            stalled.listen()
            item = path.stat()
            reader = console._IdentityReader(path, (item.st_dev, item.st_ino))
            self.addCleanup(reader.close)
            child = reader.process
            # A listening socket that never answers Hello must not hold up
            # the parent beyond the inherited deadline and bounded teardown.
            with self.assertRaises(RuntimeError):
                reader.query("GetNameOwner", "", time.monotonic() + 0.3)
            self.assertIsNotNone(child.poll())
            self.assertEqual(reader.channel.fileno(), -1)
            with self.assertRaises(RuntimeError):
                reader.query("GetNameOwner", "", time.monotonic() + 2)
            self.assertIs(reader.process, child)

    def test_private_identity_queries_bind_the_real_name_pid_and_uid(self):
        # A call to itself holds the fixture's bus name until teardown. It
        # implements no QEMU method and cannot serve as display evidence.
        with (
            tempfile.TemporaryDirectory() as directory,
            console.PrivateDisplayBus(Path(directory)) as bus,
            subprocess.Popen(
                [
                    "/usr/bin/dbus-send",
                    f"--bus=unix:path={bus.path}",
                    "--type=method_call",
                    "--print-reply",
                    "--reply-timeout=3000",
                    "--sender=org.qemu",
                    "--dest=org.qemu",
                    "/org/qemu/Display1",
                    "org.qemu.Display1.Fixture.Wait",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env=console.ENVIRONMENT,
            ) as fixture,
        ):
            try:
                deadline = time.monotonic() + 2
                while fixture.poll() is None:
                    state = console.bounded_command(
                        [
                            "/usr/bin/busctl",
                            f"--address=unix:path={bus.path}",
                            "--timeout=1",
                            "--no-pager",
                            "call",
                            console.BUS,
                            console.BUS_PATH,
                            console.BUS,
                            "NameHasOwner",
                            "s",
                            "org.qemu",
                        ],
                        deadline,
                    )
                    if state == "b true":
                        break
                    self.assertEqual(state, "b false")
                else:
                    self.fail("private bus fixture exited before owning its name")
                control = console.DisplayConsole.__new__(console.DisplayConsole)
                control.path = bus.path
                control.socket_identity = bus.socket_identity
                for _ in range(2):
                    reader = console._IdentityReader(bus.path, bus.socket_identity)
                    self.addCleanup(reader.close)
                    control._readers += (reader,)
                control.owner = ""
                owner = control._bus("GetNameOwner", deadline=deadline)
                self.assertRegex(owner, r"^:[0-9]+\.[0-9]+$")
                control.owner = owner
                self.assertEqual(
                    control._bus("GetConnectionUnixProcessID", deadline=deadline),
                    fixture.pid,
                )
                self.assertEqual(
                    control._bus("GetConnectionUnixUser", deadline=deadline),
                    os.getuid(),
                )
                self.assertIsNone(fixture.poll())
            finally:
                if fixture.poll() is None:
                    fixture.kill()
                fixture.wait(timeout=1)
            with self.assertRaises(RuntimeError):
                control._bus("GetNameOwner", deadline=time.monotonic() + 2)

    def test_real_process_byte_deadline_and_failure_bounds(self):
        code = console.bounded_command
        self.assertEqual(
            code(
                [sys.executable, "-I", "-S", "-c", "print('ok')"], time.monotonic() + 2
            ),
            "ok",
        )
        for program in (
            "print('x' * 100000)",
            "import time; time.sleep(30)",
            "raise SystemExit(1)",
        ):
            with self.subTest(program=program), self.assertRaises(RuntimeError):
                code(
                    [sys.executable, "-I", "-S", "-c", program], time.monotonic() + 0.3
                )
        with self.assertRaises(RuntimeError):
            code(["/nonexistent-s21-command"], time.monotonic() + 1)
        with self.assertRaises(RuntimeError):
            code([sys.executable], time.monotonic() - 1)

    def test_actual_private_bus_starts_answers_and_closes_without_desktop_bus(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            with console.PrivateDisplayBus(parent) as bus:
                console.validate_socket(bus.path)
                process = bus.process
                self.assertIsNotNone(process)
                response = console.bounded_command(
                    [
                        "/usr/bin/busctl",
                        f"--address=unix:path={bus.path}",
                        "--timeout=1",
                        "--no-pager",
                        "call",
                        console.BUS,
                        console.BUS_PATH,
                        console.BUS,
                        "GetId",
                    ],
                    time.monotonic() + 2,
                )
                self.assertRegex(response, r'^s "[a-f0-9]{32}"$')
            self.assertFalse(bus.path.exists())
            assert process is not None
            self.assertIsNotNone(process.poll())

    def test_existing_bus_is_never_reused_or_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            with console.PrivateDisplayBus(parent) as bus:
                old = bus.path.stat()
                with self.assertRaises(RuntimeError):
                    console.PrivateDisplayBus(parent)
                self.assertEqual(bus.path.stat().st_ino, old.st_ino)
                self.assertIsNone(bus.process.poll())


class LauncherProfileTests(unittest.TestCase):
    def test_real_profile_block_is_headless_fixed_and_cannot_weaken_other_modes(self):
        launcher = (ROOT / "qualification/v010/shell-runtime/start-vm.sh").read_text()
        begin = launcher.index("display_args=()\n")
        end = launcher.index("\nsnapshot_args=(-snapshot)", begin)
        block = launcher[begin:end]
        with tempfile.TemporaryDirectory() as directory:
            with console.PrivateDisplayBus(Path(directory)) as bus:

                def execute(
                    changes: dict[str, str] | None = None, *, advertised_backend=True
                ):
                    values = {
                        "mode": "s21-display",
                        "display_backend": "dbus",
                        "display_bus_socket": str(bus.path),
                        "acceleration": "kvm",
                        "qmp_socket": str(Path(directory) / "qmp.sock"),
                        "persistent": "0",
                        "memory": "6144",
                        "cpus": "4",
                        "source_root": str(ROOT),
                    } | (changes or {})
                    return subprocess.run(
                        [
                            "bash",
                            "-euo",
                            "pipefail",
                            "-c",
                            # This test verifies launch argument construction.
                            # The installed backend and KVM are separate runtime
                            # prerequisites. Exercise both outcomes of the
                            # same fixed probe without depending on host QEMU.
                            r"""
                            timeout() {
                                [[ "$*" == "--kill-after=1s 2s /usr/bin/qemu-system-x86_64 -display help" ]] || return 127
                                printf '%s\n' "none" "$fixture_display_backend"
                            }
                            """
                            + block
                            + '\nprintf "%s\\n" "${display_args[@]}" "${gpu_args[@]}"',
                        ],
                        env=dict(os.environ)
                        | values
                        | {
                            "fixture_display_backend": "dbus"
                            if advertised_backend
                            else "curses"
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=3,
                    )

                accepted = execute()
                self.assertEqual(accepted.returncode, 0, accepted.stderr)
                self.assertIn(f"dbus,addr=unix:path={bus.path},gl=off", accepted.stdout)
                self.assertIn("max_outputs=2", accepted.stdout)
                self.assertNotIn("vnc", accepted.stdout)
                incompatible = execute(advertised_backend=False)
                self.assertEqual(incompatible.returncode, 2)
                self.assertIn(
                    "requires the installed QEMU D-Bus backend", incompatible.stderr
                )
                for changes in (
                    {"acceleration": "tcg"},
                    {"persistent": "1"},
                    {"memory": "8192"},
                    {"cpus": "2"},
                    {"memory": "06144"},
                    {"qmp_socket": ""},
                    {"display_backend": "none"},
                    {"display_bus_socket": ""},
                    {"mode": "automated"},
                    {"mode": "interactive"},
                ):
                    with self.subTest(changes=changes):
                        self.assertNotEqual(execute(changes).returncode, 0)
                automated = execute(
                    {
                        "mode": "automated",
                        "display_backend": "none",
                        "display_bus_socket": "",
                    }
                )
                self.assertEqual(automated.returncode, 0, automated.stderr)
                self.assertIn("-display\nnone\n", automated.stdout)
                self.assertNotIn("max_outputs", automated.stdout)


if __name__ == "__main__":
    unittest.main()
