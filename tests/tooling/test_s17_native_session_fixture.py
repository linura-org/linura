"""Qualification fixture regression tests; not PAM/logind runtime evidence."""

from __future__ import annotations

import configparser
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import stat
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from tools import hyprland_display_candidate as display_build

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "qualification/v010/session-security"


def load(name: str):
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), FIXTURE / f"{name}.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


provision = load("provision-native-session")
probe = load("check-native-session")
same_uid = load("probe-same-uid")
same_uid_runner = load("run-same-uid-probes")


class S17NativeSessionFixtureTests(unittest.TestCase):
    def test_worker_entry_requires_each_specific_refusal(self):
        login = load("probe-backlight-login")
        for codes in (
            (20, 20, 32, 24, 25),
            (1, 20, 32, 24, 25),
            (20, 0, 32, 24, 25),
            (20, 20, 20, 24, 25),
            (20, 20, 32, 20, 25),
            (20, 20, 32, 24, -9),
            (20, 20, 32, 24, 30),
        ):
            with (
                self.subTest(codes=codes),
                patch.object(login.os, "getuid", return_value=1000),
                patch.object(login.socket, "socket") as sock,
                patch.object(
                    login.subprocess,
                    "run",
                    side_effect=[SimpleNamespace(returncode=c) for c in codes],
                ) as run,
            ):
                if codes != (20, 20, 32, 24, 25):
                    with self.assertRaises(RuntimeError):
                        login.check_entry_refusals()
                    continue
                login.check_entry_refusals()
                args, env, directory, extra, occupied = run.call_args_list
                self.assertEqual(args.args[0], [login.WORKER, "--unexpected"])
                self.assertEqual(env.kwargs["env"], {"LINURA_ENTRY_FIXTURE": "1"})
                self.assertEqual(directory.kwargs["cwd"], "/tmp")
                self.assertEqual(directory.args[0], [login.WORKER])
                self.assertEqual(directory.kwargs["env"], {})
                for normal in (args, env, extra, occupied):
                    self.assertEqual(normal.kwargs["cwd"], "/")
                self.assertEqual(len(extra.kwargs["pass_fds"]), 1)
                self.assertGreaterEqual(extra.kwargs["pass_fds"][0], 3)
                self.assertEqual(occupied.kwargs["pass_fds"], ())
                sock.return_value.__enter__.return_value.bind.assert_called_once_with(
                    "\0linura.backlight.identity.v4.1000"
                )

    def test_installed_worker_must_reject_an_actual_same_uid_foreign_peer(self):
        from unittest.mock import MagicMock

        login = load("probe-backlight-login")
        for code, pid, owner, group, packet, accepted in (
            (30, 42, 1000, 960, b"", True),
            (0, 42, 1000, 960, b"", False),
            (1, 42, 1000, 960, b"", False),
            (-9, 42, 1000, 960, b"", False),
            (30, 43, 1000, 960, b"", False),
            (30, 42, 1001, 960, b"", False),
            (30, 42, 1000, 1000, b"", False),
            (30, 42, 1000, 960, b"x", False),
        ):
            child = MagicMock(pid=42)
            child.poll.return_value = None
            child.wait.return_value = code
            peer = MagicMock()
            peer.recv.return_value = packet
            peer.getsockopt.return_value = struct.pack("3i", pid, owner, group)
            with (
                self.subTest(
                    code=code, pid=pid, owner=owner, group=group, packet=packet
                ),
                patch.object(login.os, "getuid", return_value=1000),
                patch.object(login.os, "getgroups", return_value=[1000]),
                patch.object(
                    login.grp,
                    "getgrnam",
                    return_value=SimpleNamespace(gr_gid=960, gr_mem=[]),
                ),
                patch.object(login.subprocess, "Popen") as popen,
                patch.object(login.socket, "socket") as sock,
            ):
                popen.return_value.__enter__.return_value = child
                sock.return_value.__enter__.return_value = peer
                if accepted:
                    login.check_foreign_peer()
                    peer.sendall.assert_not_called()
                    peer.send.assert_not_called()
                else:
                    with self.assertRaises(RuntimeError):
                        login.check_foreign_peer()

    def test_backlight_hook_inaccessible_outside_disposable_guest(self):
        with (
            patch.object(provision.os, "geteuid", return_value=1000),
            patch.object(provision.subprocess, "run") as run,
        ):
            with self.assertRaises(RuntimeError):
                provision.install_backlight_entry()
            run.assert_not_called()

    def test_backlight_stage_rejects_replaced_images_and_noncanonical_bindings(self):
        name = "linura-backlight-worker"
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(provision, "BACKLIGHT_STAGE", Path(directory)),
            patch.object(provision, "require_root_file"),
        ):
            image = Path(directory) / name
            manifest = image.with_suffix(".sha256")
            image.write_bytes(b"fixture")
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            for digest_line in (
                digest,
                digest.upper() + "\n",
                "0" * 64 + "\n",
                digest + "\n\n",
            ):
                manifest.write_text(digest_line)
                with self.assertRaises(RuntimeError):
                    provision.staged_backlight_digest(name)
            manifest.write_text(digest + "\n")
            self.assertEqual(provision.staged_backlight_digest(name), digest)
            for changed in (b"", b"other"):
                image.write_bytes(changed)
                with self.assertRaises(RuntimeError):
                    provision.staged_backlight_digest(name)

    def test_backlight_absence_requires_one_fresh_success_in_same_daemon(self):
        from unittest.mock import MagicMock

        instance = ("10", "a" * 32)
        refusal = probe.BACKLIGHT_DENIAL
        marker = probe.BACKLIGHT_SUCCESS
        release = probe.BACKLIGHT_RELEASE
        exit_denial = probe.BACKLIGHT_EXIT
        pair = "\n".join((refusal, release, marker, exit_denial))
        fresh = "\n".join((exit_denial, release, marker))
        replacement = ("11", "b" * 32)
        path = 'o "/org/freedesktop/login1/session/_31"'
        for history, after, denied, reply, other, accepted in (
            (["", refusal, pair, "", fresh], instance, 1, b"+", path, True),
            (["", refusal, pair, "", pair], instance, 1, b"+", path, False),
            (["", refusal, pair, "", marker], instance, 1, b"+", path, False),
            (["", refusal, pair, marker], instance, 1, b"+", path, False),
            (
                ["", refusal, pair.removesuffix("\n" + exit_denial)],
                instance,
                1,
                b"+",
                path,
                False,
            ),
            (
                ["", refusal, pair.replace(release + "\n", "")],
                instance,
                1,
                b"+",
                path,
                False,
            ),
            (
                ["", refusal, pair.replace(exit_denial, marker)],
                instance,
                1,
                b"+",
                path,
                False,
            ),
            ([marker], instance, 1, b"+", path, False),
            ([refusal], instance, 1, b"+", path, False),
            (["", marker], instance, 1, b"+", path, False),
            (["", ""], instance, 1, b"+", path, False),
            (["", refusal, ""], instance, 1, b"+", path, False),
            (["", refusal, marker], instance, 1, b"+", path, False),
            (["", refusal, pair + "\n" + marker], instance, 1, b"+", path, False),
            (["", refusal, refusal + "\n" + pair], instance, 1, b"+", path, False),
            (["", refusal], ("11", "b" * 32), 1, b"+", path, False),
            ([""], instance, -9, b"+", path, False),
            ([""], instance, 0, b"+", path, False),
            (["", refusal], instance, 1, b"-", path, False),
            (["", refusal], instance, 1, b"+", path + "x", False),
        ):
            listener = MagicMock()
            peer = MagicMock()
            listener.accept.return_value = (peer, None)
            peer.getsockopt.return_value = struct.pack("3i", 123, 1000, 1000)
            peer.recv.return_value = reply
            with (
                self.subTest(
                    history=history,
                    after=after,
                    reply=reply,
                    denied=denied,
                    other=other,
                ),
                patch.object(probe, "BACKLIGHT_SOCKET"),
                patch.object(probe.Path, "iterdir", return_value=[]),
                patch.object(
                    probe, "command", side_effect=["", path, other, "", path, ""]
                ),
                patch.object(
                    probe,
                    "authority_instance",
                    side_effect=[instance, after, replacement, replacement],
                ),
                patch.object(probe, "backlight_events", side_effect=history),
                patch.object(
                    probe.subprocess,
                    "run",
                    return_value=SimpleNamespace(returncode=denied),
                ),
            ):
                if accepted:
                    result = probe.inspect_backlight_absence(
                        Mock(), listener, 1000, "1"
                    )
                    self.assertIs(result["brightness_qualified"], False)
                    self.assertIs(result["worker_exit_refused"], True)
                    self.assertIs(result["polkit_challenge_required"], True)
                    self.assertIs(result["single_use_inventory"], True)
                    self.assertEqual(result["authority_pid"], 10)
                    self.assertEqual(result["authority_invocation"], "a" * 32)
                else:
                    with self.assertRaises(RuntimeError):
                        probe.inspect_backlight_absence(Mock(), listener, 1000, "1")

    def test_refused_bootstrap_exposes_only_fixed_current_boot_diagnostics(self):
        denied = b"KMS: DRM_IOCTL_MODE_CREATE_DUMB failed: Permission denied\n"
        sample = b"linura-security-owner: startup/native-sample\n"
        invocation = "a" * 32
        with patch.object(probe.subprocess, "run") as run:
            for body, status, expected in (
                (denied + sample, 0, "kms-dumb-buffer-denied"),
                (sample, 0, "native-sample"),
                (b"foreign: " + sample, 0, "unclassified"),
                (denied, 1, "unclassified"),
            ):
                run.return_value = SimpleNamespace(stdout=body, returncode=status)
                self.assertEqual(probe.startup_refusal(1000, 734, invocation), expected)
            args = run.call_args.args[0]
            self.assertIn("--boot", args)
            self.assertIn("--lines=8", args)
            split = args.index("+")
            self.assertIn("_PID=734", args[:split])
            self.assertIn("_UID=1000", args[:split])
            self.assertIn("_EXE=/usr/bin/Hyprland", args[:split])
            self.assertIn("_SYSTEMD_INVOCATION_ID=" + invocation, args[split:])
            self.assertIn(
                "_SYSTEMD_UNIT=linura-security-owner@1000.service", args[split:]
            )
            run.side_effect = subprocess.TimeoutExpired("journalctl", 2)
            self.assertEqual(
                probe.startup_refusal(1000, 734, invocation), "unclassified"
            )

    def test_s21_observer_is_fixed_fresh_and_source_bound(self):
        source = "a" * 40
        image = b"bounded-observer-test-input"
        digest = hashlib.sha256(image).hexdigest()
        with (
            tempfile.TemporaryDirectory() as work,
            patch.object(provision, "S21_AUTHORITY_INPUTS", Path(work)),
            patch.object(provision, "require_disposable_guest") as guest,
            patch.object(provision, "require_root_file") as immutable,
            patch.object(provision.subprocess, "run") as run,
        ):
            executable = Path(work) / "stock-loopback"
            executable.write_bytes(image)
            executable.chmod(0o700)
            record = Path(work) / "stock-loopback.txt"
            record.write_text(
                f"LNS21LO:1\nsource_sha={source}\nobserver_sha256={digest}\n"
            )
            provision.start_stock_observer(source)
            guest.assert_called_once_with()
            self.assertEqual(
                immutable.call_args_list, [call(executable), call(record)] * 2
            )
            run.assert_called_once_with(
                [
                    "/usr/bin/setpriv",
                    "--no-new-privs",
                    "--bounding-set=-all,+bpf,+perfmon",
                    "--inh-caps=-all",
                    "--ambient-caps=-all",
                    str(executable),
                ],
                env={"PATH": "/usr/bin", "LC_ALL": "C"},
                stdin=subprocess.DEVNULL,
                check=True,
                timeout=5,
            )
            run.reset_mock()
            with self.assertRaises(RuntimeError):
                provision.start_stock_observer("b" * 40)
            executable.chmod(0o755)
            with self.assertRaises(RuntimeError):
                provision.start_stock_observer(source)
            executable.chmod(0o700)
            executable.write_bytes(image + b"x")
            with self.assertRaises(RuntimeError):
                provision.start_stock_observer(source)
            run.assert_not_called()
            executable.write_bytes(image)
            run.side_effect = lambda *a, **kw: executable.write_bytes(image + b"x")
            with self.assertRaises(RuntimeError):
                provision.start_stock_observer(source)

    def test_s21_authority_readiness_requires_the_complete_private_interface(self):
        xml = (ROOT / "interfaces/dbus/org.linura.S21Qualification1.xml").read_text()

        def wrap(description: str) -> str:
            return json.dumps({"type": "s", "data": [description]})

        provision.require_s21_authority_interface(wrap(xml))
        for description in (
            xml.replace("BeginKeptAdoption", "Step"),
            xml.replace(
                '<method name="Step">', '<method name="Other"/><method name="Step">'
            ),
            xml.replace("a(tttt)", "a(ttt)"),
            xml.replace('direction="out"', 'direction="in"'),
            xml.replace('value="experimental"', 'value="stable"'),
            "<node/>",
        ):
            with self.subTest(description=description), self.assertRaises(RuntimeError):
                provision.require_s21_authority_interface(wrap(description))
        with self.assertRaises(RuntimeError):
            provision.require_s21_authority_interface(xml)

    def test_s21_authority_readiness_retries_only_an_unfinished_read(self):
        xml = (ROOT / "interfaces/dbus/org.linura.S21Qualification1.xml").read_text()
        valid = json.dumps({"type": "s", "data": [xml]})
        failed = subprocess.CompletedProcess([], 1, "")
        ready = subprocess.CompletedProcess([], 0, valid)
        with (
            patch.object(
                provision.subprocess, "run", side_effect=[failed, ready]
            ) as bus,
            patch.object(provision.time, "sleep"),
        ):
            provision.wait_for_s21_authority_interface()
            self.assertEqual(bus.call_count, 2)
            self.assertIn("--auto-start=no", bus.call_args.args[0])
            self.assertEqual(bus.call_args.kwargs["stdin"], subprocess.DEVNULL)
        invalid = subprocess.CompletedProcess([], 0, "{}")
        with patch.object(provision.subprocess, "run", return_value=invalid) as bus:
            with self.assertRaises(RuntimeError):
                provision.wait_for_s21_authority_interface()
            bus.assert_called_once()

    def test_s21_authority_installer_requires_exact_artifact_and_boot(self):
        source = "a" * 40
        boot = "11112222-1234-4567-89ab-0123456789ab"
        binary = b"qualification component fixture"
        digest = hashlib.sha256(binary).hexdigest()
        manifest = f"LNS21QA:1\nsource_sha={source}\nauthority_sha256={digest}\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root / "candidate"
            inputs.mkdir()
            (inputs / "linura-authorityd").write_bytes(binary)
            record = inputs / "binding.txt"
            authority = root / "linura-authorityd"
            authority.write_bytes(b"default authority fixture")
            boot_file = root / "boot_id"
            boot_file.write_text(boot + "\n", encoding="ascii")
            marker = root / "s21-display-qualification"
            with (
                patch.object(provision, "require_disposable_guest"),
                patch.object(provision, "require_root_file"),
                patch.object(provision, "S21_AUTHORITY_INPUTS", inputs),
                patch.object(provision, "AUTHORITY", authority),
                patch.object(provision, "BOOT_ID", boot_file),
                patch.object(provision, "S21_AUTHORITY_MARKER", marker),
                patch.object(
                    provision, "command", return_value="MainPID=17\nActiveState=active"
                ) as systemd,
            ):
                for bad in (
                    manifest.replace(source, "b" * 40),
                    manifest.replace(digest, "c" * 64),
                    manifest + "other=true\n",
                    manifest,
                ):
                    record.write_text(bad, encoding="ascii")
                    with self.assertRaises(RuntimeError):
                        provision.install_s21_authority(display_build, source)
                    self.assertFalse(marker.exists())
                    self.assertEqual(
                        authority.read_bytes(), b"default authority fixture"
                    )
                systemd.return_value = "MainPID=0\nActiveState=inactive"
                provision.install_s21_authority(display_build, source)
                self.assertEqual(authority.read_bytes(), binary)
                self.assertEqual(stat.S_IMODE(authority.stat().st_mode), 0o755)
                self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o644)
                self.assertEqual(
                    marker.read_text(encoding="ascii"),
                    f"LNS21Q:1\nsource_sha={source}\nboot_id={boot}\nauthority_sha256={digest}\n",
                )
                with self.assertRaisesRegex(RuntimeError, "must be fresh"):
                    provision.install_s21_authority(display_build, source)

    def test_compositor_secure_entry_requires_kernel_flag_and_complete_credential_drop(
        self,
    ):
        status = {
            "Uid": "1000 1000 1000 1000",
            "Gid": "1000 1000 1000 1000",
            "TracerPid": "0",
            "NoNewPrivs": "0",
            **{
                key: "0000000000000000"
                for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")
            },
        }

        def wire(pairs):
            return b"".join(struct.pack("<QQ", *pair) for pair in pairs)

        good = wire([(6, 4096), (23, 1), (0, 0)])
        probe.validate_native_compositor_entry(status, good, 1000, 1000, b"2\n")
        for policy in (b"", b"1\n", b"3\n", b"00\n", b"2", b"2\n0"):
            with self.subTest(policy=policy), self.assertRaises(RuntimeError):
                probe.validate_native_compositor_entry(status, good, 1000, 1000, policy)
        for key, value in (
            ("Uid", "0 0 0 0"),
            ("Gid", "1000 991 991 991"),
            ("TracerPid", "1"),
            ("NoNewPrivs", "1"),
            *(
                (key, "0000000000000001")
                for key in ("CapInh", "CapPrm", "CapEff", "CapAmb")
            ),
        ):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                probe.validate_native_compositor_entry(
                    {**status, key: value}, good, 1000, 1000, b"2\n"
                )
        for auxiliary in (
            b"",
            good[:-1],
            bytes(1025),
            wire([(23, 0), (0, 0)]),
            wire([(23, 1)]),
            wire([(23, 1), (23, 1), (0, 0)]),
            wire([(23, 1), (0, 0), (6, 4096)]),
            wire([(23, 1), (0, 1)]),
        ):
            with self.subTest(auxiliary=auxiliary), self.assertRaises(RuntimeError):
                probe.validate_native_compositor_entry(
                    status, auxiliary, 1000, 1000, b"2\n"
                )

    def test_candidate_installer_refuses_host_before_loading_or_copying(self):
        with (
            patch.object(
                provision, "require_disposable_guest", side_effect=RuntimeError("host")
            ),
            patch.object(provision, "display_candidate") as candidate,
            patch.object(provision.os, "replace") as replace,
        ):
            with self.assertRaisesRegex(RuntimeError, "host"):
                provision.install_display_candidate(Path("/unread/header"))
            candidate.assert_not_called()
            replace.assert_not_called()

    def test_candidate_installation_copies_verified_bytes_and_keeps_actual_owner_header(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            built = root / "candidate"
            built.mkdir()
            binary, header = built / "Hyprland", root / "configured-owner.h"
            binary.write_bytes(b"component fixture compositor output")
            header.write_bytes(b"component fixture configured owner identity")
            installed, owner_header = root / "Hyprland", root / "owner-build.h"
            installed.write_bytes(b"old reference compositor")
            old_inode = installed.stat().st_ino
            metadata = {
                "files": {
                    "Hyprland": {
                        "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                        "size": binary.stat().st_size,
                    }
                }
            }

            def install_secure_entry(*args):
                self.assertEqual(
                    args, ("/usr/lib/linura/linura-hyprland-install-secure-entry",)
                )
                installed.chmod(0o2755)
                return ""

            with (
                patch.object(provision, "require_disposable_guest"),
                patch.object(provision, "require_root_file"),
                patch.object(
                    provision,
                    "display_candidate",
                    return_value=(display_build, metadata),
                ) as verify,
                patch.object(provision, "COMPOSITOR", installed),
                patch.object(provision, "CANDIDATE_ROOT", built),
                patch.object(provision, "OWNER_BUILD_HEADER", owner_header),
                patch.object(provision.Path, "glob", return_value=[]),
                patch.object(
                    provision, "command", side_effect=install_secure_entry
                ) as secure,
            ):
                provision.install_display_candidate(header)
            verify.assert_called_once_with(header)
            self.assertEqual(installed.read_bytes(), binary.read_bytes())
            self.assertNotEqual(installed.stat().st_ino, old_inode)
            secure.assert_called_once_with(
                "/usr/lib/linura/linura-hyprland-install-secure-entry"
            )
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o2755)
            self.assertEqual(owner_header.read_bytes(), header.read_bytes())
            self.assertEqual(stat.S_IMODE(owner_header.stat().st_mode), 0o644)

    def test_running_or_deleted_reference_compositor_blocks_candidate_copy(self):
        for suffix in ("", " (deleted)"):
            with (
                self.subTest(suffix=suffix),
                patch.object(provision, "require_disposable_guest"),
                patch.object(provision, "require_root_file"),
                patch.object(
                    provision, "display_candidate", return_value=(display_build, {})
                ),
                patch.object(
                    provision.Path,
                    "glob",
                    return_value=[
                        SimpleNamespace(
                            readlink=lambda: Path("/usr/bin/Hyprland" + suffix)
                        )
                    ],
                ),
                patch.object(display_build.artifacts, "_bind_file") as copy,
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "reference compositor must exit"
                ):
                    provision.install_display_candidate(Path("/configured/header"))
                copy.assert_not_called()

    def test_native_probe_rejects_different_running_compositor_inode(self):
        with tempfile.TemporaryDirectory() as directory:
            installed = Path(directory) / "Hyprland"
            installed.write_bytes(b"installed candidate")
            other = SimpleNamespace(
                st_dev=installed.stat().st_dev, st_ino=installed.stat().st_ino + 1
            )
            with (
                patch.object(provision, "require_disposable_guest"),
                patch.object(provision, "require_root_file"),
                patch.object(
                    provision, "display_candidate", return_value=(display_build, {})
                ),
                patch.object(provision, "COMPOSITOR", installed),
                patch.object(
                    provision, "Path", return_value=SimpleNamespace(stat=lambda: other)
                ),
                patch.object(display_build.artifacts, "_bind_file") as bind,
            ):
                with self.assertRaisesRegex(
                    RuntimeError, "not executing the installed"
                ):
                    provision.inspect_display_candidate(123)
                bind.assert_not_called()

    def test_native_probe_hashes_executing_candidate_and_rejects_changed_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            installed = Path(directory) / "Hyprland"
            installed.write_bytes(b"installed candidate")
            metadata = {
                "source_sha": "a" * 40,
                "integration_source_digest": "b" * 64,
                "native_write_faults": False,
                "files": {
                    "Hyprland": {
                        "sha256": hashlib.sha256(installed.read_bytes()).hexdigest(),
                        "size": installed.stat().st_size,
                    }
                },
            }
            with (
                patch.object(provision, "require_disposable_guest"),
                patch.object(provision, "require_root_file"),
                patch.object(
                    provision,
                    "display_candidate",
                    return_value=(display_build, metadata),
                ),
                patch.object(provision, "COMPOSITOR", installed),
                patch.object(
                    provision, "Path", return_value=SimpleNamespace(stat=installed.stat)
                ),
            ):
                report = provision.inspect_display_candidate(123)
                self.assertEqual(
                    report["binary_sha256"], metadata["files"]["Hyprland"]["sha256"]
                )
                self.assertIs(report["native_write_faults"], False)
                self.assertIs(report["native_display_execution_qualified"], False)
                installed.write_bytes(b"changed candidate")
                with self.assertRaisesRegex(
                    RuntimeError, "differs from the built candidate"
                ):
                    provision.inspect_display_candidate(123)

    def test_sleep_asset_reader_rejects_mutability_links_oversize_and_read_drift(self):
        path = Path("/usr/lib/linura/s17-test-asset")
        payload = b"bounded component bytes"
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        valid = dict(
            st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1, st_size=len(payload)
        )

        def metadata(file):
            return [directory] * len(path.parents) + [file]

        with (
            patch.object(
                probe.Path, "lstat", side_effect=metadata(SimpleNamespace(**valid))
            ),
            patch.object(probe.Path, "open", return_value=io.BytesIO(payload)),
        ):
            self.assertEqual(probe.bounded_asset(path), payload)
        for field, wrong in (
            ("st_mode", stat.S_IFLNK | 0o777),
            ("st_mode", stat.S_IFREG | 0o666),
            ("st_uid", 1000),
            ("st_nlink", 2),
            ("st_size", 65537),
        ):
            with (
                self.subTest(field=field, wrong=wrong),
                patch.object(
                    probe.Path,
                    "lstat",
                    side_effect=metadata(SimpleNamespace(**(valid | {field: wrong}))),
                ),
                patch.object(probe.Path, "open") as read,
            ):
                with self.assertRaises(RuntimeError):
                    probe.bounded_asset(path)
                read.assert_not_called()
        for actual in (payload[:-1], payload + b"changed", b"x" * 65537):
            with (
                patch.object(
                    probe.Path, "lstat", side_effect=metadata(SimpleNamespace(**valid))
                ),
                patch.object(probe.Path, "open", return_value=io.BytesIO(actual)),
            ):
                with self.assertRaises(RuntimeError):
                    probe.bounded_asset(path)
        for wrong in (
            SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0),
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o777, st_uid=0),
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=1000),
        ):
            with (
                patch.object(probe.Path, "lstat", return_value=wrong),
                patch.object(probe.Path, "open") as read,
            ):
                with self.assertRaises(RuntimeError):
                    probe.bounded_asset(path)
                read.assert_not_called()

    def test_native_sleep_asset_check_binds_installed_bytes_not_enforcement(self):
        payload = b"component fixture, not native qualification\n"
        with patch.object(probe, "bounded_asset", return_value=payload) as read:
            digests = probe.inspect_sleep_gate_assets()
            self.assertEqual(len(digests), 4)
            self.assertEqual(read.call_count, 8)
            for source, installed in probe.SLEEP_GATE_ASSETS:
                self.assertIn(
                    call(Path("/opt/linura-source") / source), read.call_args_list
                )
                self.assertIn(call(Path("/") / installed), read.call_args_list)
                self.assertEqual(
                    digests[installed], probe.hashlib.sha256(payload).hexdigest()
                )
        with patch.object(
            probe, "bounded_asset", side_effect=[payload, payload + b"changed"]
        ):
            with self.assertRaisesRegex(RuntimeError, "differs from exact source"):
                probe.inspect_sleep_gate_assets()
        for error in (OSError("missing"), RuntimeError("mutable or oversized")):
            with patch.object(probe, "bounded_asset", side_effect=error):
                with self.assertRaises(type(error)):
                    probe.inspect_sleep_gate_assets()
        source = (FIXTURE / "check-native-session.py").read_text()
        self.assertIn('"native_sleep_gate_enforcement_qualified": False', source)

    def same_uid_report(self):
        return {
            "schema_version": 2,
            "claim": "native-same-uid-process-access-cases-only",
            "native_owner_pid": 100,
            "native_owner_invocation": "a" * 32,
            "owner_start_ticks": "12345",
            "native_compositor_pid": 99,
            "native_compositor_invocation": "b" * 32,
            "compositor_start_ticks": "12340",
            "ptrace_scope": 0,
            "checks": {
                f"{prefix}{name}-open-denied": True
                for prefix in ("same-uid-", "compositor-same-uid-")
                for name in ("mem", "environ", "auxv")
            }
            | {
                "same-uid-ptrace-seize-denied": True,
                "compositor-same-uid-ptrace-seize-denied": True,
                "loader-canary-positive-control": True,
                "compositor-loader-preload-refused": True,
                "egl-vendor-override-positive-control": True,
            },
            "s17_complete": False,
            "native_authentication_qualified": False,
            "release_support_promotion": False,
        }

    def test_loader_refusal_requires_working_positive_control_and_successful_compositor(
        self,
    ):
        library = Path("/usr/lib/linura/qualification/liblinura-s21-loader-canary.so")
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        regular = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1, st_size=1234
        )
        marker = b"linura-loader-canary:loaded\n"
        good = subprocess.CompletedProcess([], 0, stderr=marker)
        refused = subprocess.CompletedProcess([], 0, stderr=b"")
        for positive, negative, succeeds in (
            (good, refused, True),
            (refused, refused, False),
            (good, good, False),
            (good, subprocess.CompletedProcess([], 1, stderr=b""), False),
            (good, subprocess.CompletedProcess([], 0, stderr=b"x" * 65537), False),
        ):
            with (
                self.subTest(succeeds=succeeds),
                patch.object(
                    same_uid.Path,
                    "lstat",
                    side_effect=[directory] * len(library.parents) + [regular],
                ),
                patch.object(
                    same_uid.subprocess, "run", side_effect=[positive, negative]
                ),
            ):
                if succeeds:
                    self.assertEqual(
                        same_uid.probe_secure_loader(),
                        {
                            "loader-canary-positive-control": True,
                            "compositor-loader-preload-refused": True,
                        },
                    )
                else:
                    with self.assertRaises(RuntimeError):
                        same_uid.probe_secure_loader()

    def test_egl_vendor_override_requires_a_working_native_positive_control(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        regular = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o755, st_uid=0, st_nlink=1, st_size=1234
        )
        marker = b"linura-loader-canary:loaded\n"
        for status, output, succeeds in (
            (0, marker, True),
            (0, b"", False),
            (1, marker, False),
            (0, b"x" * 65537, False),
        ):
            with (
                self.subTest(status=status, succeeds=succeeds),
                patch.object(
                    same_uid.Path,
                    "lstat",
                    side_effect=lambda path: (
                        regular
                        if path.name
                        in {"linura-s21-egl-loader-probe", "linura-s21-egl-vendor.json"}
                        else directory
                    ),
                    autospec=True,
                ),
                patch.object(
                    same_uid.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], status, stderr=output),
                ) as run,
            ):
                if succeeds:
                    self.assertEqual(
                        same_uid.probe_egl_vendor_override(),
                        {"egl-vendor-override-positive-control": True},
                    )
                    environment = run.call_args.kwargs["env"]
                    self.assertNotIn("LD_PRELOAD", environment)
                    self.assertEqual(
                        environment["__EGL_VENDOR_LIBRARY_FILENAMES"],
                        "/usr/lib/linura/qualification/linura-s21-egl-vendor.json",
                    )
                else:
                    with self.assertRaises(RuntimeError):
                        same_uid.probe_egl_vendor_override()

    def test_native_egl_refusal_requires_original_service_journal_and_no_marker(self):
        unit = b"Environment=__EGL_VENDOR_LIBRARY_FILENAMES=/usr/lib/linura/qualification/linura-s21-egl-vendor.json\n"
        facts = {
            "MainPID": "1234",
            "InvocationID": "a" * 32,
            "ActiveState": "active",
            "SubState": "running",
        }
        for status, output, error, changed, succeeds in (
            (0, b"", b"", False, True),
            (1, b"", b"", False, True),
            (0, b"linura-loader-canary:loaded\n", b"", False, False),
            (1, b"", b"journal failed", False, False),
            (2, b"", b"", False, False),
            (0, b"", b"", True, False),
        ):
            with (
                self.subTest(status=status, changed=changed, succeeds=succeeds),
                patch.object(probe, "bounded_asset", return_value=unit),
                patch.object(
                    probe,
                    "properties",
                    side_effect=[
                        facts,
                        {**facts, "InvocationID": "b" * 32} if changed else facts,
                    ],
                ),
                patch.object(
                    probe, "command", return_value="native compositor startup"
                ),
                patch.object(
                    probe.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess(
                        [], status, stdout=output, stderr=error
                    ),
                ),
            ):
                if succeeds:
                    self.assertEqual(
                        probe.inspect_native_egl_override_refusal(1234),
                        {
                            "egl_vendor_override_refused": True,
                            "compositor_invocation": "a" * 32,
                        },
                    )
                else:
                    with self.assertRaises(RuntimeError):
                        probe.inspect_native_egl_override_refusal(1234)
        with (
            patch.object(probe, "bounded_asset", return_value=unit),
            patch.object(probe, "properties", return_value=facts),
            patch.object(probe, "command", return_value=""),
            patch.object(probe.subprocess, "run") as run,
        ):
            with self.assertRaisesRegex(RuntimeError, "journal is unavailable"):
                probe.inspect_native_egl_override_refusal(1234)
            run.assert_not_called()

    def test_native_process_attack_probe_cannot_attach_before_guest_guard(self):
        with (
            patch.object(
                same_uid, "require_guest", side_effect=RuntimeError("wrong guest")
            ),
            patch.object(same_uid.ctypes, "CDLL") as libc,
            patch.object(same_uid, "service_identity") as service,
        ):
            with self.assertRaisesRegex(RuntimeError, "wrong guest"):
                same_uid.probe()
            libc.assert_not_called()
            service.assert_not_called()
        with (
            patch.object(same_uid_runner.os, "geteuid", return_value=1000),
            patch.object(same_uid_runner.subprocess, "run") as command,
            patch.object(
                same_uid_runner.importlib.util, "spec_from_file_location"
            ) as loader,
        ):
            with self.assertRaises(RuntimeError):
                same_uid_runner.require_guest()
            command.assert_not_called()
            loader.assert_not_called()

    def test_yama_is_restored_after_success_denial_malformed_report_or_timeout(self):
        report = self.same_uid_report()
        result = subprocess.CompletedProcess([], 0, json.dumps(report).encode())
        for failure in (
            None,
            RuntimeError("synthetic failure"),
            subprocess.TimeoutExpired("fixed probe", 20),
        ):
            with (
                self.subTest(failure=type(failure).__name__),
                patch.object(same_uid_runner, "require_guest"),
                patch.object(
                    same_uid_runner.Path, "open", return_value=io.StringIO("1\n")
                ),
                patch.object(same_uid_runner, "set_scope") as scope,
                patch.object(
                    same_uid_runner.subprocess,
                    "run",
                    return_value=result,
                    side_effect=failure,
                ),
            ):
                if failure:
                    with self.assertRaises(type(failure)):
                        same_uid_runner.run()
                else:
                    self.assertEqual(same_uid_runner.run(), report)
                self.assertEqual(
                    scope.call_args_list,
                    [call("0"), call("1")],
                )
        for result in (
            subprocess.CompletedProcess([], 1, b""),
            subprocess.CompletedProcess([], 0, b"[]"),
            subprocess.CompletedProcess([], 0, b"x" * 16385),
        ):
            with (
                self.subTest(code=result.returncode, length=len(result.stdout)),
                patch.object(same_uid_runner, "require_guest"),
                patch.object(
                    same_uid_runner.Path, "open", return_value=io.StringIO("1\n")
                ),
                patch.object(same_uid_runner, "set_scope") as scope,
                patch.object(same_uid_runner.subprocess, "run", return_value=result),
            ):
                with self.assertRaises(RuntimeError):
                    same_uid_runner.run()
                self.assertEqual(
                    scope.call_args_list,
                    [call("0"), call("1")],
                )
        with (
            patch.object(
                same_uid_runner,
                "require_guest",
                side_effect=RuntimeError("wrong guest"),
            ),
            patch.object(same_uid_runner, "set_scope") as scope,
        ):
            with self.assertRaises(RuntimeError):
                same_uid_runner.run()
            scope.assert_not_called()

    def test_native_process_report_rejects_missing_failure_coercion_or_scope_promotion(
        self,
    ):
        report = self.same_uid_report()
        self.assertEqual(same_uid_runner.validate_report(report), report)
        for field in report:
            changed = dict(report)
            del changed[field]
            with self.subTest(missing=field), self.assertRaises(RuntimeError):
                same_uid_runner.validate_report(changed)
        for field, value in (
            ("schema_version", 1),
            ("native_compositor_pid", 100),
            ("native_compositor_pid", True),
            ("native_compositor_invocation", "0" * 32),
            ("compositor_start_ticks", "0"),
            ("s17_complete", True),
            ("native_authentication_qualified", True),
            ("release_support_promotion", True),
            ("ptrace_scope", 1),
            ("ptrace_scope", False),
            ("native_owner_pid", True),
            ("owner_start_ticks", "0"),
        ):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                same_uid_runner.validate_report(dict(report, **{field: value}))
        for key in report["checks"]:
            for value in (False, 1, "true", None):
                changed = dict(report, checks=dict(report["checks"], **{key: value}))
                with (
                    self.subTest(check=key, value=value),
                    self.assertRaises(RuntimeError),
                ):
                    same_uid_runner.validate_report(changed)
        with self.assertRaises(ValueError):
            same_uid_runner.unique_object([("checks", {}), ("checks", {})])

    def test_locked_native_power_recovery_never_dispatches_or_trusts_a_reply(self):
        source = (
            ROOT / "apps/linura-shell/security-owner/native_runtime.cpp"
        ).read_text()
        recovery = source.split("void NativeRuntime::recoverNativeTransition()", 1)[
            1
        ].split("void NativeRuntime::recoverNativeUnlock()", 1)[0]
        for method in (
            "GetSessionTransitionRequestStatus",
            "RecoverSessionTransition",
            "AcknowledgeSessionTransition",
        ):
            self.assertIn(f'QStringLiteral("{method}")', recovery)
        for forbidden in (
            "ConvergeSession",
            "dispatchPrepared",
            "commitSuspend(",
            "applyNative(",
            "protocol->dispatch",
        ):
            self.assertNotIn(forbidden, recovery)
        self.assertIn("transitionRecoveryAttempts >= 3", recovery)
        self.assertIn("decodeNativeTransitionStatus", recovery)
        self.assertIn("transitionFence.active()", recovery)
        self.assertIn(
            "stillCurrent(NativePeerPurpose::ControlApproval, control)", recovery
        )
        self.assertNotIn("reply->reply()", recovery)
        self.assertNotIn("reply->isError()", recovery)

    def test_provisioning_cannot_touch_a_non_guest_environment(self):
        with (
            patch.object(provision.os, "geteuid", return_value=1000),
            patch.object(provision, "command") as command,
        ):
            with self.assertRaisesRegex(RuntimeError, "root inside the disposable VM"):
                provision.provision()
            command.assert_not_called()
        for host in ("none", "docker", "podman", "microsoft", "oracle", "vmware"):
            with (
                self.subTest(host=host),
                patch.object(provision.os, "geteuid", return_value=0),
                patch.object(provision, "command", return_value=host),
                patch.object(
                    provision.importlib.util, "spec_from_file_location"
                ) as install,
            ):
                with self.assertRaisesRegex(RuntimeError, "non-QEMU"):
                    provision.provision()
                install.assert_not_called()
        with (
            patch.object(provision.os, "geteuid", return_value=0),
            patch.object(provision, "command", return_value="qemu"),
            patch.object(
                provision.os,
                "uname",
                return_value=SimpleNamespace(nodename="unrelated-qemu-guest"),
            ),
            patch.object(
                provision.importlib.util, "spec_from_file_location"
            ) as install,
        ):
            with self.assertRaisesRegex(RuntimeError, "dedicated qualification guest"):
                provision.provision()
            install.assert_not_called()

    def test_guest_identity_uses_kernel_hostname_without_optional_executable(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        for virtualization in ("qemu", "kvm"):
            with (
                self.subTest(virtualization=virtualization),
                patch.object(provision.os, "geteuid", return_value=0),
                patch.object(
                    provision.os,
                    "uname",
                    return_value=SimpleNamespace(nodename="linura-v010-shell"),
                ),
                patch.object(
                    provision, "command", return_value=virtualization
                ) as command,
                patch.object(provision.Path, "read_text", return_value="ID=arch\n"),
                patch.object(provision.Path, "lstat", return_value=directory),
            ):
                provision.require_disposable_guest()
                command.assert_called_once_with("systemd-detect-virt", "--vm")
        for wrong in ("ID=ubuntu\n", "ID=arch-derivative\n", ""):
            with (
                self.subTest(os_release=wrong),
                patch.object(provision.os, "geteuid", return_value=0),
                patch.object(
                    provision.os,
                    "uname",
                    return_value=SimpleNamespace(nodename="linura-v010-shell"),
                ),
                patch.object(provision, "command", return_value="qemu"),
                patch.object(provision.Path, "read_text", return_value=wrong),
            ):
                with self.assertRaisesRegex(RuntimeError, "pinned Arch substrate"):
                    provision.require_disposable_guest()

    def test_exact_source_image_loader_supports_python312_dataclasses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image_source = root / "tools/image.py"
            image_source.parent.mkdir(parents=True)
            image_source.write_text(
                "from dataclasses import dataclass\n"
                "@dataclass(frozen=True)\n"
                "class ExactSourceImage:\n"
                "    name: str\n",
                encoding="utf-8",
            )
            sys.modules.pop("linura_image", None)
            with patch.object(provision, "SOURCE_ROOT", root):
                loaded = provision.load_image_module()
            self.assertEqual(loaded.ExactSourceImage("s17").name, "s17")
            self.assertIs(sys.modules["linura_image"], loaded)

    def test_native_owner_build_uses_the_full_fixed_vm_cpu_envelope(self):
        self.assertEqual(
            provision.native_owner_build_command(Path("/tmp/native-build")),
            [
                "cmake",
                "--build",
                "/tmp/native-build",
                "--target",
                "linura-security-owner",
                "--parallel",
                "4",
            ],
        )

    def test_bounded_native_build_terminates_its_process_group_before_cleanup(self):
        process = SimpleNamespace(pid=4242)
        process.wait = Mock(
            side_effect=[
                subprocess.TimeoutExpired(["cmake"], 900),
                143,
                143,
            ]
        )
        with (
            patch.object(provision.subprocess, "Popen", return_value=process) as popen,
            patch.object(provision.os, "killpg") as killpg,
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                provision.run_bounded_process_group(["cmake"], timeout=900)
        popen.assert_called_once_with(["cmake"], start_new_session=True)
        self.assertEqual(
            process.wait.call_args_list,
            [call(timeout=900), call(timeout=5), call()],
        )
        self.assertEqual(
            killpg.call_args_list,
            [
                call(4242, provision.signal.SIGTERM),
                call(4242, provision.signal.SIGKILL),
            ],
        )

    def test_bounded_native_build_escalates_only_after_term_grace_expires(self):
        process = SimpleNamespace(pid=4343)
        process.wait = Mock(
            side_effect=[
                subprocess.TimeoutExpired(["cmake"], 900),
                subprocess.TimeoutExpired(["cmake"], 5),
                -9,
            ]
        )
        with (
            patch.object(provision.subprocess, "Popen", return_value=process),
            patch.object(provision.os, "killpg") as killpg,
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                provision.run_bounded_process_group(["cmake"], timeout=900)
        self.assertEqual(
            process.wait.call_args_list,
            [call(timeout=900), call(timeout=5), call()],
        )
        self.assertEqual(
            killpg.call_args_list,
            [
                call(4343, provision.signal.SIGTERM),
                call(4343, provision.signal.SIGKILL),
            ],
        )

    def test_bounded_native_build_preserves_nonzero_build_failure(self):
        process = SimpleNamespace(pid=4444)
        process.wait = Mock(return_value=7)
        with (
            patch.object(provision.subprocess, "Popen", return_value=process),
            patch.object(provision.os, "killpg") as killpg,
        ):
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                provision.run_bounded_process_group(["cmake"], timeout=900)
        self.assertEqual(failure.exception.returncode, 7)
        self.assertEqual(failure.exception.cmd, ["cmake"])
        killpg.assert_not_called()

    def test_leader_diagnostics_never_adopt_a_replacement_or_echo_service_text(self):
        for code, status, expected in (
            ("1", "0", "exited-cleanly"),
            ("1", "3", "exited-unsuccessfully"),
            ("2", "1", "terminal-hangup"),
            ("3", "11", "terminated-by-signal"),
            ("unknown", "untrusted", "no-main-process"),
        ):
            with patch.object(
                probe,
                "properties",
                return_value={"ExecMainCode": code, "ExecMainStatus": status},
            ) as query:
                self.assertEqual(probe.compositor_leader_failure(0), expected)
                self.assertEqual(
                    probe.compositor_leader_failure(42), "image-mismatch-or-exit"
                )
                query.assert_called_once()

    def test_compositor_is_the_real_pam_logind_leader_not_a_lingering_wrapper(self):
        unit = configparser.ConfigParser(interpolation=None, strict=False)
        unit.optionxform = lambda optionstr: optionstr
        unit.read(FIXTURE / "fixtures/linura-s17-session.service")
        service = unit["Service"]
        self.assertEqual(service["User"], "linura")
        self.assertEqual(service["PAMName"], "linura-s17-qualification")
        self.assertEqual(
            service["ExecStart"],
            "/usr/bin/Hyprland --config /etc/linura-qualification/s17-hyprland.conf",
        )
        self.assertEqual(service["StandardInput"], "tty")
        self.assertEqual(service["TTYPath"], "/dev/tty1")
        self.assertEqual(service["Restart"], "no")
        # A conflicting stop alone may run in parallel with the new PAM
        # session. The old VT hangup must finish before the new login.
        self.assertEqual(unit["Unit"]["Conflicts"], "getty@tty1.service")
        self.assertEqual(
            unit["Unit"]["After"].split(),
            ["systemd-logind.service", "getty@tty1.service"],
        )
        self.assertEqual(service["TTYVHangup"], "yes")
        self.assertEqual(unit["Unit"]["Requires"], "systemd-logind.service")
        environment = [
            line.removeprefix("Environment=")
            for line in (FIXTURE / "fixtures/linura-s17-session.service")
            .read_text()
            .splitlines()
            if line.startswith("Environment=")
        ]
        self.assertEqual(
            [value for value in environment if value.startswith("LIBSEAT_BACKEND=")],
            ["LIBSEAT_BACKEND=logind"],
        )
        self.assertEqual(
            [value for value in environment if value.startswith("AQ_TRACE=")],
            ["AQ_TRACE=1"],
        )
        self.assertFalse(
            any(
                value.startswith(("AQ_NO_ATOMIC=", "HYPRLAND_TRACE=", "WAYLAND_DEBUG="))
                for value in environment
            )
        )
        pam = (FIXTURE / "fixtures/linura-s17-qualification.pam").read_text()
        self.assertIn("auth required pam_deny.so", pam)
        self.assertIn("account include system-local-login", pam)
        self.assertIn("session include system-local-login", pam)
        self.assertNotIn("pam_permit", pam)

    def test_native_session_facts_fail_closed_on_each_missing_or_substituted_field(
        self,
    ):
        facts = {
            "User": "1000",
            "Leader": "123",
            "Type": "wayland",
            "Class": "user",
            "State": "active",
            "Active": "yes",
            "Remote": "no",
            "Seat": "seat0",
            "VTNr": "1",
            "Service": "linura-s17-qualification",
            "Id": "c2",
            "TimestampMonotonic": "123456",
        }
        probe.validate_session(facts, 1000, 123)
        for key in facts:
            for replacement in (None, "", "unknown"):
                changed = dict(facts)
                if replacement is None:
                    del changed[key]
                else:
                    changed[key] = replacement
                # Session IDs are bounded native labels; "unknown" can be a
                # valid label, but cannot substitute any qualified fact.
                if key == "Id" and replacement == "unknown":
                    continue
                with (
                    self.subTest(key=key, replacement=replacement),
                    self.assertRaises(RuntimeError),
                ):
                    probe.validate_session(changed, 1000, 123)
        for key, value in (
            ("User", "0"),
            ("Leader", "124"),
            ("Type", "tty"),
            ("Class", "manager"),
            ("Remote", "yes"),
            ("TimestampMonotonic", "0123"),
            ("Id", "../../tty1"),
        ):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                probe.validate_session(dict(facts, **{key: value}), 1000, 123)

    def test_storage_service_replacement_requires_same_disk_and_retired_sender(self):
        before = {
            "provider_owner": ":1.31",
            "provider_invocation": "1" * 32,
            "device_number": 2048,
            "disk_sequence": 31,
            "version": "2.11.2",
        }
        after = before | {"provider_owner": ":1.33", "provider_invocation": "2" * 32}
        proof = probe.storage_replacement(before, after, "b false")
        self.assertEqual(proof["replacement_owner"], after["provider_owner"])
        self.assertEqual(proof["replacement_invocation"], after["provider_invocation"])
        self.assertIs(proof["old_owner_gone"], True)
        for key, value in [
            ("provider_owner", before["provider_owner"]),
            ("provider_invocation", before["provider_invocation"]),
            ("device_number", 4096),
            ("disk_sequence", 32),
            ("version", "2.12.0"),
        ]:
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                probe.storage_replacement(before, after | {key: value}, "b false")
        for status in ("b true", "false", "", "u 0"):
            with self.subTest(status=status), self.assertRaises(RuntimeError):
                probe.storage_replacement(before, after, status)

    def test_storage_daemon_requires_supervised_bus_process_and_exact_launch(self):
        image = "/usr/lib/udisks2/udisksd"
        facts = {
            "MainPID": "43",
            "InvocationID": "1" * 32,
            "Type": "dbus",
            "BusName": "org.freedesktop.UDisks2",
            "ActiveState": "active",
            "SubState": "running",
            "FragmentPath": "/usr/lib/systemd/system/udisks2.service",
            "DropInPaths": "",
        }
        with (
            patch.object(probe, "properties", return_value=facts) as props,
            patch.object(probe, "command", return_value="u 43") as bus,
            patch.object(probe.Path, "resolve", return_value=Path(image)),
            patch.object(
                probe.Path,
                "open",
                return_value=io.BytesIO(image.encode("ascii") + b"\0"),
            ) as argv,
        ):
            self.assertEqual(
                probe.storage_daemon_invocation(":1.3", ("busctl",)), "1" * 32
            )
            bus.assert_called_once_with(
                "busctl", "GetConnectionUnixProcessID", "s", ":1.3"
            )
            for key, value in [
                ("InvocationID", "0" * 32),
                ("DropInPaths", "/tmp/test.conf"),
                ("MainPID", "44"),
                ("ActiveState", "failed"),
                ("Type", "simple"),
                ("BusName", "org.example.Other"),
                ("FragmentPath", "/tmp/udisks2.service"),
            ]:
                props.return_value = facts | {key: value}
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    probe.storage_daemon_invocation(":1.3", ("busctl",))
            props.return_value = facts
            argv.return_value = io.BytesIO(image.encode("ascii") + b"\0--replace\0")
            with self.assertRaises(RuntimeError):
                probe.storage_daemon_invocation(":1.3", ("busctl",))

    def test_native_polkit_127_bootstrap_attests_exact_launch_and_denies_substitution(
        self,
    ) -> None:
        # Old #224 bootstrap checks missed Polkit's final supervised process
        # and argv identity. Ensure this independent check fails closed before
        # accepting any newly merged #234-#240 native owner as bootstrapped.
        image = probe.POLKIT_IMAGE
        argv = (image, "--no-debug", "--log-level=notice")
        facts = {
            "ActiveState": "active",
            "SubState": "running",
            "FragmentPath": "/usr/lib/systemd/system/polkit.service",
            "DropInPaths": "",
            "MainPID": "4390",
            "InvocationID": "c" * 32,
            "ExecStart": (
                "{ path="
                + image
                + " ; argv[]="
                + " ".join(argv)
                + " ; ignore_errors=no ; pid=4390 }"
            ),
        }
        cmdline = b"\x00".join(part.encode() for part in argv) + b"\x00"
        status = {"Uid": "996\t996\t996\t996"}
        expected = {
            "pid": 4390,
            "uid": 996,
            "invocation": "c" * 32,
            "image": image,
            "argv": list(argv),
        }
        self.assertEqual(
            probe.validate_native_polkit_process(facts, cmdline, status, 996),
            expected,
        )
        substitutions = [
            (dict(facts, ActiveState="activating"), cmdline, status, 996),
            (dict(facts, FragmentPath="/tmp/polkit.service"), cmdline, status, 996),
            (
                dict(
                    facts,
                    DropInPaths="/etc/systemd/system/polkit.service.d/inject.conf",
                ),
                cmdline,
                status,
                996,
            ),
            (dict(facts, MainPID="0"), cmdline, status, 996),
            (dict(facts, InvocationID="0" * 32), cmdline, status, 996),
            (
                dict(
                    facts,
                    ExecStart=facts["ExecStart"].replace(
                        "--log-level=notice", "--log-level=debug"
                    ),
                ),
                cmdline,
                status,
                996,
            ),
            (
                dict(facts, ExecStart=facts["ExecStart"] + " { path=/tmp/evil }"),
                cmdline,
                status,
                996,
            ),
            (
                facts,
                cmdline.replace(b"--log-level=notice", b"--log-level=debug"),
                status,
                996,
            ),
            (facts, cmdline + b"--replace\x00", status, 996),
            (facts, cmdline, {"Uid": "0\t0\t0\t0"}, 996),
            (facts, cmdline, status, 0),
        ]
        for candidate in substitutions:
            case_facts, case_argv, case_status, case_uid = candidate
            with (
                self.subTest(source=case_facts, argv=case_argv, uid=case_uid),
                self.assertRaises(RuntimeError),
            ):
                probe.validate_native_polkit_process(
                    case_facts, case_argv, case_status, case_uid
                )

    def test_display_discovery_bootstrap_requires_fresh_complete_caller_bound_report(
        self,
    ):
        lock = "session:lock:11111111-1111-4111-8111-111111111111:1000:c2:42:22222222-2222-4222-8222-222222222222:1"
        prefix = "LNDL:1;display:topology:11111111-1111-4111-8111-111111111111:1000:c2:42:seat0:"
        fields = {
            "lock_resource": lock,
            "layout": prefix
            + "33333333-3333-4333-8333-333333333333:3;1:2:enabled:1920:1080:60000:1000:0:0:0:-;",
            "observed_at_unix_ms": "1000",
            "valid_for_ms": "2000",
            "execution_authority": "none",
            "output.0.handle": "1",
            "output.0.generation": "2",
            "output.0.can_disable": "true",
            "output.0.powered": "true",
            "output.0.modes": "1920,1080,60000",
        }

        def encode(fields):
            return "\n".join(f"{key}={value}" for key, value in fields.items())

        text = encode(fields)
        probe.validate_display_discovery(text, lock, prefix, 1100)
        for changed in [
            fields | {"lock_resource": lock.replace(":1000:", ":1001:")},
            fields | {"layout": fields["layout"].replace("seat0", "seat1")},
            fields | {"execution_authority": "prepared"},
            fields | {"observed_at_unix_ms": "1200"},
            fields | {"observed_at_unix_ms": "01000"},
            fields | {"valid_for_ms": "2001"},
            fields | {"valid_for_ms": "0"},
            fields | {"output.0.modes": ""},
            fields | {"output.0.powered": "unknown"},
            fields | {"unexpected": "true"},
            {
                key: value
                for key, value in fields.items()
                if key != "output.0.generation"
            },
        ]:
            with self.subTest(changed=changed), self.assertRaises(RuntimeError):
                probe.validate_display_discovery(encode(changed), lock, prefix, 1100)
        for malformed in [text + "\noutput.0.handle=1", "x" * 65537, "missing"]:
            with self.assertRaises(RuntimeError):
                probe.validate_display_discovery(malformed, lock, prefix, 1100)
        with self.assertRaises(RuntimeError):
            probe.validate_display_discovery(text, lock, prefix, 3000)

    def test_cold_boot_attests_polkit_after_automatic_owner_and_still_fails_closed(
        self,
    ):
        facts = {
            "User": "1000",
            "Leader": "123",
            "Type": "wayland",
            "Class": "user",
            "State": "active",
            "Active": "yes",
            "Remote": "no",
            "Seat": "seat0",
            "VTNr": "1",
            "Service": "linura-s17-qualification",
            "Id": "c2",
            "TimestampMonotonic": "123456",
        }
        boot = "11111111-1111-1111-1111-111111111111"
        invocation = "a" * 32
        owner_uuid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        lock = f"resource=session:lock:{boot}:1000:c2:123456:{owner_uuid}:1"
        capability = "/usr/lib/linura/linura-security-owner cap_ipc_lock=ep"
        replies = {
            ("id", "-u", "linura"): "1000",
            (
                "runuser",
                "-u",
                "linura",
                "--",
                "/usr/bin/linuractl",
                "own-display-snapshot",
            ): "\n".join(
                [
                    f"lock_resource={lock.removeprefix('resource=')}",
                    f"layout=LNDL:1;display:topology:{boot}:1000:c2:123456:seat0:33333333-3333-4333-8333-333333333333:3;1:2:enabled:1920:1080:60000:1000:0:0:0:-;",
                    "observed_at_unix_ms=1000",
                    "valid_for_ms=2000",
                    "execution_authority=none",
                    "output.0.handle=1",
                    "output.0.generation=2",
                    "output.0.can_disable=true",
                    "output.0.powered=true",
                    "output.0.modes=1920,1080,60000",
                ]
            ),
            (
                "systemctl",
                "show",
                "--property=MainPID",
                "--value",
                "linura-s17-session.service",
            ): "123",
            ("loginctl", "list-sessions", "--no-legend", "--no-pager"): "c2",
            (
                "systemctl",
                "show",
                "--property=InvocationID",
                "--value",
                "linura-security-owner@1000.service",
            ): invocation,
            (
                "/usr/bin/getcap",
                "-n",
                "/usr/lib/linura/linura-security-owner",
            ): capability,
            (
                "systemctl",
                "show",
                "--property=MainPID",
                "--value",
                "linura-security-owner@1000.service",
            ): "456",
        }
        status = {"NoNewPrivs": "0"} | {
            name: "0000000000000000"
            for name in ("CapInh", "CapPrm", "CapEff", "CapAmb")
        }
        for failure in (None, "daemon unavailable", "supervised identity changed"):
            with self.subTest(failure=failure):
                guard = Mock()
                compositor_candidate = {"binary_sha256": "c" * 64}
                candidate_probe = Mock(return_value=compositor_candidate)
                guest = SimpleNamespace(
                    require_disposable_guest=guard,
                    inspect_display_candidate=candidate_probe,
                    S21_AUTHORITY_MARKER=Mock(
                        exists=Mock(return_value=False),
                        is_symlink=Mock(return_value=False),
                    ),
                )
                spec = SimpleNamespace(loader=SimpleNamespace(exec_module=Mock()))
                commands = []
                polkit_identity = {"pid": 789, "invocation": "b" * 32}

                def run(args, **kwargs):
                    guard.assert_called_once()
                    commands.append(args)
                    return SimpleNamespace(returncode=0, stdout=lock)

                def attest_polkit():
                    self.assertIn(
                        [
                            "runuser",
                            "-u",
                            "linura",
                            "--",
                            "/usr/bin/linuractl",
                            "own-session-lock",
                        ],
                        commands,
                    )
                    if failure:
                        raise RuntimeError(failure)
                    return polkit_identity

                with (
                    patch.object(
                        probe.importlib.util,
                        "spec_from_file_location",
                        return_value=spec,
                    ),
                    patch.object(
                        probe.importlib.util, "module_from_spec", return_value=guest
                    ),
                    patch.object(
                        probe, "command", side_effect=lambda *args: replies[args]
                    ),
                    patch.object(probe, "properties", return_value=facts),
                    patch.object(probe, "properties_from_proc", return_value=status),
                    patch.object(
                        probe,
                        "inspect_native_compositor_entry",
                        return_value={"kernel_secure_exec": True},
                    ) as secure_entry,
                    patch.object(
                        probe,
                        "inspect_native_egl_override_refusal",
                        return_value={
                            "egl_vendor_override_refused": True,
                            "compositor_invocation": "d" * 32,
                        },
                    ) as loader_refusal,
                    patch.object(probe, "wait_for_automatic_watcher") as watcher,
                    patch.object(
                        probe, "inspect_native_polkit", side_effect=attest_polkit
                    ) as polkit,
                    patch.object(probe, "inspect_sleep_gate_assets", return_value={}),
                    patch.object(
                        probe.Path, "resolve", return_value=Path("/usr/bin/Hyprland")
                    ),
                    patch.object(probe.Path, "read_text", return_value=boot),
                    patch.object(probe.time, "monotonic", return_value=100),
                    patch.object(probe.time, "time_ns", return_value=1_100_000_000),
                    patch.object(probe.subprocess, "run", side_effect=run),
                ):
                    if failure:
                        with self.assertRaisesRegex(RuntimeError, failure):
                            probe.inspect()
                    else:
                        report = probe.inspect()
                        self.assertEqual(
                            report["native_polkit_supervision"], polkit_identity
                        )
                        self.assertEqual(
                            report["native_display_compositor_build"],
                            compositor_candidate,
                        )
                    candidate_probe.assert_called_once_with(123)
                    secure_entry.assert_called_once_with(123, 1000)
                    watcher.assert_called_once_with(1000)
                    polkit.assert_called_once()
                    if failure:
                        loader_refusal.assert_not_called()
                    else:
                        loader_refusal.assert_called_once_with(123)
                        self.assertTrue(
                            report["native_compositor_loader_refusal"][
                                "egl_vendor_override_refused"
                            ]
                        )
                self.assertFalse(
                    any(
                        args[0] == "systemctl"
                        and any(
                            "polkit" in arg or "security-owner" in arg
                            for arg in args[1:]
                        )
                        for args in commands
                    )
                )

    def test_automatic_owner_requires_and_orders_polkit_on_cold_boot(self):
        unit = configparser.ConfigParser(interpolation=None, strict=False)
        unit.read(ROOT / "packaging/systemd/system/linura-security-owner@.service")
        for relationship in ("Requires", "After"):
            self.assertIn("polkit.service", unit["Unit"][relationship].split())

    def test_automatic_watcher_retains_only_closed_failure_categories(self):
        for outcome in (
            "success",
            "resources",
            "start-limit-hit",
            "unit-start-limit-hit",
            "trigger-limit-hit",
        ):
            self.assertEqual(
                probe.automatic_watcher_state(
                    f"Result={outcome}\nActiveState=failed\n"
                ),
                ("failed", outcome),
            )
        for wire in (
            "ActiveState=active\n",
            "ActiveState=active\nResult=success\nResult=success\n",
            "ActiveState=active\nResult=success\nExecStart=untrusted\n",
            "ActiveState=arbitrary\nResult=success\n",
            "ActiveState=failed\nResult=untrusted-payload\n",
            "ActiveState=active\nResult=success\n" + "x" * 128,
        ):
            with self.subTest(wire=wire), self.assertRaises(RuntimeError) as error:
                probe.automatic_watcher_state(wire)
            self.assertNotIn("untrusted", str(error.exception))

    def test_automatic_watcher_waits_only_for_observed_readiness(self):
        states = [
            SimpleNamespace(
                returncode=0,
                stdout=f"ActiveState={state}\nResult=success\n",
            )
            for state in ("deactivating", "inactive", "activating", "active")
        ]
        with (
            patch.object(probe.time, "monotonic", return_value=100),
            patch.object(probe.time, "sleep") as pause,
            patch.object(probe.subprocess, "run", side_effect=states) as run,
        ):
            probe.wait_for_automatic_watcher(1000)
        self.assertEqual(run.call_count, 4)
        self.assertEqual(pause.call_count, 3)
        for request in run.call_args_list:
            self.assertEqual(
                request.args[0],
                [
                    "systemctl",
                    "show",
                    "--property=ActiveState,Result",
                    "linura-security-owner@1000.path",
                ],
            )
            self.assertEqual(request.kwargs["timeout"], 10)

    def test_automatic_watcher_rejects_terminal_unknown_and_failed_reads(self):
        for result in (
            SimpleNamespace(
                returncode=0,
                stdout="ActiveState=failed\nResult=trigger-limit-hit\n",
            ),
            SimpleNamespace(
                returncode=0,
                stdout="ActiveState=unknown\nResult=success\n",
            ),
            SimpleNamespace(
                returncode=4,
                stdout="ActiveState=active\nResult=success\n",
            ),
            SimpleNamespace(
                returncode=-15,
                stdout="ActiveState=active\nResult=success\n",
            ),
            SimpleNamespace(
                returncode=0,
                stdout="ActiveState=active\nResult=success\n" + " " * 128,
            ),
        ):
            with (
                self.subTest(result=result),
                patch.object(probe.time, "monotonic", return_value=100),
                patch.object(probe.time, "sleep") as pause,
                patch.object(probe.subprocess, "run", return_value=result) as run,
                self.assertRaises(RuntimeError),
            ):
                probe.wait_for_automatic_watcher(1000)
            run.assert_called_once()
            pause.assert_not_called()

    def test_automatic_watcher_cannot_renew_budget_or_accept_late_activity(self):
        for times in ([100, 110], [100, 100, 110]):
            with (
                self.subTest(times=times),
                patch.object(probe.time, "monotonic", side_effect=times),
                patch.object(probe.time, "sleep") as pause,
                patch.object(
                    probe.subprocess,
                    "run",
                    return_value=SimpleNamespace(
                        returncode=0,
                        stdout="ActiveState=active\nResult=success\n",
                    ),
                ) as run,
                self.assertRaises(RuntimeError),
            ):
                probe.wait_for_automatic_watcher(1000)
            self.assertEqual(run.call_count, len(times) - 2)
            pause.assert_not_called()
        with (
            patch.object(probe.time, "monotonic", return_value=100),
            patch.object(probe.time, "sleep"),
            patch.object(
                probe.subprocess,
                "run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout="ActiveState=inactive\nResult=success\n",
                ),
            ) as run,
            self.assertRaises(RuntimeError),
        ):
            probe.wait_for_automatic_watcher(1000)
        self.assertEqual(run.call_count, 100)

    def test_automatic_watcher_charges_observations_to_one_budget(self):
        with (
            patch.object(
                probe.time, "monotonic", side_effect=[100, 100, 101, 102, 105, 106]
            ),
            patch.object(probe.time, "sleep"),
            patch.object(
                probe.subprocess,
                "run",
                side_effect=[
                    SimpleNamespace(
                        returncode=0,
                        stdout="ActiveState=inactive\nResult=success\n",
                    ),
                    SimpleNamespace(
                        returncode=0,
                        stdout="ActiveState=active\nResult=success\n",
                    ),
                ],
            ) as run,
        ):
            probe.wait_for_automatic_watcher(1000)
        self.assertEqual(
            [request.kwargs["timeout"] for request in run.call_args_list], [10, 5]
        )

    def test_automatic_watcher_transport_timeout_is_not_retried(self):
        with (
            patch.object(probe.time, "monotonic", return_value=100),
            patch.object(
                probe.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired("systemctl", 10),
            ) as run,
            self.assertRaises(subprocess.TimeoutExpired),
        ):
            probe.wait_for_automatic_watcher(1000)
        run.assert_called_once()

    def test_watcher_restarts_with_its_manager_without_widening_activation(self):
        unit = configparser.ConfigParser(interpolation=None, strict=False)
        unit.read(ROOT / "packaging/systemd/system/linura-security-owner@.path")
        for relationship in ("After", "BindsTo", "PartOf"):
            self.assertEqual(unit["Unit"][relationship], "user@%i.service")
        self.assertEqual(unit["Path"]["TriggerLimitIntervalSec"], "120s")
        self.assertEqual(unit["Path"]["TriggerLimitBurst"], "5")
        self.assertEqual(unit["Install"]["WantedBy"], "user@%i.service")

    def test_bootstrap_report_does_not_claim_full_s17_authentication_or_support(self):
        source = (FIXTURE / "check-native-session.py").read_text()
        self.assertIn('"claim": "native-session-bootstrap-only"', source)
        self.assertIn('"native_authentication_qualified": False', source)
        self.assertIn('"s17_complete": False', source)
        self.assertIn('"release_support_promotion": False', source)
        self.assertNotIn('"start", f"linura-security-owner', source)
        self.assertNotIn('"enable", f"linura-security-owner', source)
        self.assertIn('"own-session-lock"', source)
        self.assertIn('"NoNewPrivs") != "0"', source)


if __name__ == "__main__":
    unittest.main()
