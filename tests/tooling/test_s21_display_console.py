"""Connector-control component refusals, never real compositor acceptance."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest
import subprocess
from unittest.mock import mock_open, patch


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
        if request[4] == "SetUIInfo":
            return self.changed.get("SetUIInfo", "")
        self.assertEqual(request[1:4], [console.BUS, console.BUS_PATH, console.BUS])
        method = request[4]
        values = {
            "GetNameOwner": f's "{self.owner}"',
            "GetConnectionUnixProcessID": f"u {self.pid}",
            "GetConnectionUnixUser": f"u {os.getuid()}",
        }
        return self.changed.get(method, values[method])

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
            ("GetNameOwner", 's "org.qemu"'),
            ("GetConnectionUnixProcessID", f"u {self.pid + 1}"),
            ("GetConnectionUnixUser", f"u {os.getuid() + 1}"),
        ):
            with self.subTest(key=key):
                self.changed = {key: value}
                with self.assertRaises(RuntimeError):
                    console.DisplayConsole(self.path, self.pid)
        for pid in (True, 0, -1, 0x80000000, "42"):
            with self.subTest(pid=pid), self.assertRaises(RuntimeError):
                console.DisplayConsole(self.path, pid)
        self.assertFalse(any("SetUIInfo" in request for request in self.requests))

    def test_lost_ack_drift_or_owner_replacement_is_terminal_without_retry(self):
        for key, value in (
            ("SetUIInfo", "unexpected acknowledgement"),
            ((1, "Head"), "u 0"),
            ("GetNameOwner", 's ":1.2"'),
            ("GetConnectionUnixProcessID", f"u {self.pid + 1}"),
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


class BoundedProcessTests(unittest.TestCase):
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
