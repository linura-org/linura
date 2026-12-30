from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]

FIXTURE_PATHS = (
    "contracts/v010-shell-runtime-qualification.toml",
    "contracts/v010-shell-runtime-substrate.toml",
    "contracts/v010-workstation-acceptance.toml",
    "contracts/v010-workstation-qualification.toml",
    ".github/workflows/v010-shell-runtime-qualification.yml",
    ".github/workflows/v010-qualification.yml",
    "packaging/systemd/user/linura-shell.service",
    "packaging/systemd/user/linurad.service",
    "packaging/wireplumber/linura-session-audio.lua",
    "packaging/arch/archiso/packages.linura",
    "packaging/arch/archiso/airootfs/etc/skel/.config/hypr/hyprland.lua",
    "apps/linurad/Cargo.toml",
    "crates/linura-agent-runtime/Cargo.toml",
    "crates/linura-capability-sdk/Cargo.toml",
    "crates/linura-control/Cargo.toml",
    "crates/linura-core/Cargo.toml",
    "crates/linura-dbus/Cargo.toml",
    "crates/linura-graph/Cargo.toml",
    "crates/linura-hardware/Cargo.toml",
    "crates/linura-intent/Cargo.toml",
    "crates/linura-library/Cargo.toml",
    "crates/linura-lifecycle/Cargo.toml",
    "crates/linura-linux-observation/Cargo.toml",
    "crates/linura-observation/Cargo.toml",
    "crates/linura-observation-control/Cargo.toml",
    "crates/linura-planner/Cargo.toml",
    "crates/linura-policy/Cargo.toml",
    "crates/linura-protocol/Cargo.toml",
    "crates/linura-provenance/Cargo.toml",
    "crates/linura-provider-sdk/Cargo.toml",
    "crates/linura-transaction/Cargo.toml",
    "apps/linura-shell/qualification-controller.qml",
    "apps/linura-shell/qualification-palette.qml",
    "apps/linura-shell/qualification-quick-settings.qml",
    "apps/linura-shell/qualification-panel.qml",
    "apps/linura-shell/panel/WorkstationPanel.qml",
    "apps/linura-shell/tray/SystemTrayView.qml",
    "apps/linura-shell/status/WorkstationStatus.qml",
    "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml",
    "apps/linura-shell/bridge/CMakeLists.txt",
    "apps/linura-shell/bridge/audio_session_controller.h",
    "apps/linura-shell/bridge/audio_session_controller.cpp",
    "apps/linura-shell/bridge/session_controller.h",
    "apps/linura-shell/bridge/session_controller.cpp",
    "apps/linura-shell/bridge/session_receipt.h",
    "apps/linura-shell/bridge/session_receipt.cpp",
    "apps/linura-shell/plugins/session/SessionControls.qml",
    "apps/linura-shell/plugins/power/PowerControls.qml",
    "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml",
    "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml",
    "apps/linura-shell/plugins/notifications-osd/manifest.json",
    "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml",
    "apps/linura-shell/plugins/command-palette/CommandPalette.qml",
    "apps/linura-shell/ui/CMakeLists.txt",
    "qualification/v010/shell-runtime/native-keyboard.c",
    "qualification/v010/shell-runtime/check-gpu-pm.py",
    "qualification/v010/shell-runtime/virtual-keyboard-unstable-v1.xml",
    "tools/verify_tray_keyboard.py",
    "qualification/v010/shell-runtime/provision-shell-runtime.sh",
    "qualification/v010/shell-runtime/run-shell-runtime.sh",
    "qualification/v010/shell-runtime/start-vm.sh",
    "qualification/v010/workstation-acceptance/record-session.sh",
    "qualification/v010/workstation-acceptance/run-live-session.sh",
    "qualification/v010/workstation-acceptance/launch-interactive.sh",
    "qualification/v010/workstation-acceptance/capture-hardware-session.sh",
    "qualification/v010/workstation-acceptance/run-hardware-qualification.sh",
    "schemas/v010-maintained-workstation-fixture.v1.schema.json",
    "tools/workstation_acceptance.py",
    "tools/development_workspace.py",
    "tools/development_storage.py",
    "scripts/prepare_qualification_storage.sh",
    "tools/codex/doctor.py",
    "tools/workstation_capture_lock.py",
    "tools/workstation_q11_runner.py",
    "qualification/v010/shell-runtime/prepare-substrate.sh",
    "qualification/v010/shell-runtime/verify-substrate.py",
    "qualification/v010/shell-runtime/fixtures/linger-app",
    "qualification/v010/shell-runtime/fixtures/forking-app",
    "qualification/v010/shell-runtime/fixtures/linura-shell-qualification.service",
    "qualification/v010/shell-runtime/fixtures/linura-palette-qualification.service",
    "qualification/v010/shell-runtime/fixtures/linura-quick-settings-qualification.service",
    "qualification/v010/shell-runtime/fixtures/linura-panel-qualification.service",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationVisible.desktop",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationHidden.desktop",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationTerminal.desktop",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationForking.desktop",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationStale.desktop",
)


class V010ShellRuntimeQualificationTests(unittest.TestCase):
    def test_recording_timer_cleanup_reaps_the_wait_without_holding_output(self):
        source = (
            ROOT / "qualification/v010/shell-runtime/run-shell-runtime.sh"
        ).read_text()
        start = source.index("# One process owns the wait and signal.")
        end = source.index("recording_deadline_pid=$!", start) + len(
            "recording_deadline_pid=$!"
        )
        timer = source[start:end]
        program = (
            "recording_duration_budget=30\nrecording_parent_pid=$BASHPID\n"
            + timer
            + '\nsleep 0.1\nkill "$recording_deadline_pid"\n'
            + 'wait "$recording_deadline_pid" 2>/dev/null || true\n'
            + 'if kill -0 "$recording_deadline_pid" 2>/dev/null; then exit 8; fi\n'
            + "printf cleaned\n"
        )
        # communicate() waits for inherited stdout/stderr to close. The old
        # shell/sleep timer retains those pipes for its entire budget. The
        # separate test timeout leaves scheduling margin without waiting for it.
        result = subprocess.run(
            ["bash", "-c", program], capture_output=True, timeout=10
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"cleaned")

    def test_recording_timer_still_fails_the_original_run_when_budget_expires(self):
        source = (
            ROOT / "qualification/v010/shell-runtime/run-shell-runtime.sh"
        ).read_text()
        start = source.index("# One process owns the wait and signal.")
        end = source.index("recording_deadline_pid=$!", start) + len(
            "recording_deadline_pid=$!"
        )
        program = (
            "trap 'printf deadline; exit 7' USR1\n"
            + "recording_duration_budget=1\nrecording_parent_pid=$BASHPID\n"
            + source[start:end]
            + '\nwait "$recording_deadline_pid"\nexit 9\n'
        )
        result = subprocess.run(
            ["bash", "-c", program], capture_output=True, timeout=10
        )
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(result.stdout, b"deadline")

    def _copy_fixture(self, root: Path) -> None:
        for relative in FIXTURE_PATHS:
            source = ROOT / relative
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)

    def _run(self, root: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                str(ROOT / "tools/check_v010_shell_runtime_qualification.py"),
                str(root),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_tray_keyboard_return_waits_for_native_popup_unmap(self) -> None:
        source = (ROOT / "apps/linura-shell/tray/SystemTrayView.qml").read_text(
            encoding="utf-8"
        )
        self.assertIn("function restoreKeyboardAfterNativeUnmap()", source)
        self.assertIn("&& !overflowWindow.backingWindowVisible", source)
        self.assertEqual(
            source.count("Qt.callLater(root.restoreKeyboardAfterNativeUnmap)"), 2
        )
        self.assertNotIn(
            "if (root.overflowKeyboardReturnPending && !overflowWindow.visible)",
            source,
        )

    def test_runtime_qualification_contract_is_valid(self) -> None:
        result = self._run(ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_kvm_runtime_is_pinned_without_software_fallback(self) -> None:
        cases = (
            (
                "contracts/v010-shell-runtime-qualification.toml",
                'vm_acceleration = "kvm"',
                'vm_acceleration = "tcg"',
                "vm_acceleration",
            ),
            (
                ".github/workflows/v010-shell-runtime-qualification.yml",
                "VM_ACCELERATION: kvm",
                "VM_ACCELERATION: tcg",
                "VM_ACCELERATION: kvm",
            ),
            (
                ".github/workflows/v010-shell-runtime-qualification.yml",
                '[[ "$VM_ACCELERATION" == kvm ]]\n          [[ -c /dev/kvm ]]',
                '[[ "$VM_ACCELERATION" == kvm ]]\n          true # unverified accelerator',
                "[[ -c /dev/kvm ]]",
            ),
            (
                "qualification/v010/shell-runtime/start-vm.sh",
                "[[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]",
                "true # unverified device",
                "/dev/kvm",
            ),
            (
                ".github/workflows/v010-shell-runtime-qualification.yml",
                '--acceleration "$VM_ACCELERATION"',
                "--acceleration tcg",
                "two exact guarded S17 private-copy boots",
            ),
        )
        for relative, original, substitution, expected in cases:
            with self.subTest(relative=relative, original=original):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self._copy_fixture(root)
                    path = root / relative
                    source = path.read_text(encoding="utf-8")
                    self.assertIn(original, source)
                    path.write_text(
                        source.replace(original, substitution, 1), encoding="utf-8"
                    )
                    result = self._run(root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected, result.stderr)

    def test_substrate_builder_requires_its_own_private_kvm_readiness(self):
        relative = ".github/workflows/v010-shell-runtime-qualification.yml"
        source = (ROOT / relative).read_text()
        start = source.index("      - name: Verify substrate builder KVM access")
        end = source.index(
            "      - name: Restore official Arch base-image cache", start
        )
        step = source[start:end]
        for marker in (
            "if: steps.prepared-substrate.outputs.cache-hit != 'true'",
            '[[ "$VM_ACCELERATION" == kvm ]]',
            "[[ -c /dev/kvm ]]",
            'sudo chown "$(id -u):$(id -g)" /dev/kvm',
            "sudo chmod 0600 /dev/kvm",
            'test "$(stat -c \'%u:%g:%a:%F\' /dev/kvm)" = "$(id -u):$(id -g):600:character special file"',
            "[[ -r /dev/kvm && -w /dev/kvm ]]",
            step,
        ):
            with (
                self.subTest(marker=marker),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary)
                self._copy_fixture(root)
                (root / relative).write_text(
                    source[:start]
                    + step.replace(marker, "true # unverified readiness", 1)
                    + source[end:]
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "substrate builder requires verified private KVM access",
                    result.stderr,
                )

    def test_required_qualification_scripts_retain_executable_modes(self) -> None:
        # The shell runtime calls the recorder directly; losing the Git execute
        # bit during a rebase must fail locally before expensive guest setup.
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            self.assertEqual(self._run(root).returncode, 0)
            for relative in (
                "qualification/v010/shell-runtime/run-shell-runtime.sh",
                "qualification/v010/shell-runtime/prepare-substrate.sh",
                "qualification/v010/workstation-acceptance/record-session.sh",
                "qualification/v010/workstation-acceptance/launch-interactive.sh",
                "qualification/v010/workstation-acceptance/run-hardware-qualification.sh",
            ):
                with self.subTest(relative=relative):
                    script = root / relative
                    original_mode = script.stat().st_mode
                    script.chmod(0o644)
                    result = self._run(root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(
                        f"shell runtime qualification script not executable or untrusted: {relative}",
                        result.stderr,
                    )
                    script.chmod(original_mode)

    def test_runtime_teardown_uses_supported_exact_inactive_state_probe(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            run_script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = run_script.read_text(encoding="utf-8")
            marker = 'systemctl --user show --property=ActiveState --value "$unit"'
            self.assertIn(marker, text)
            run_script.write_text(
                text.replace(
                    marker,
                    'systemctl --user is-inactive --quiet "$unit"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "supported exact inactive-state probe",
                result.stderr,
            )

    def test_substrate_cache_policy_cannot_cache_qualification_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            substrate = root / "contracts/v010-shell-runtime-substrate.toml"
            text = substrate.read_text(encoding="utf-8")
            marker = "qualification_evidence = false"
            self.assertIn(marker, text)
            substrate.write_text(
                text.replace(marker, "qualification_evidence = true", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cache_policy.qualification_evidence", result.stderr)

    def test_substrate_cache_policy_cannot_cache_linura_build_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            substrate = root / "contracts/v010-shell-runtime-substrate.toml"
            text = substrate.read_text(encoding="utf-8")
            marker = "linura_build_outputs = false"
            self.assertIn(marker, text)
            substrate.write_text(
                text.replace(marker, "linura_build_outputs = true", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cache_policy.linura_build_outputs", result.stderr)

    def test_builder_prepared_cache_key_must_bind_contract_and_builder(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "key: linura-v010-prepared-v1-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('contracts/v010-shell-runtime-substrate.toml', 'qualification/v010/shell-runtime/prepare-substrate.sh', 'tools/arch_qualification_package_inputs.py', 'contracts/s21-hyprland-build-environment.toml', 'tools/hyprland_display_environment.py') }}"
            self.assertGreaterEqual(text.count(marker), 2)
            workflow.write_text(
                text.replace(marker, "key: linura-v010-prepared-v1-unbound", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("prepared runtime cache key must bind", result.stderr)

    def test_runtime_prepared_cache_key_must_bind_contract_and_builder(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "key: linura-v010-prepared-v1-${{ runner.os }}-${{ runner.arch }}-${{ hashFiles('contracts/v010-shell-runtime-substrate.toml', 'qualification/v010/shell-runtime/prepare-substrate.sh', 'tools/arch_qualification_package_inputs.py', 'contracts/s21-hyprland-build-environment.toml', 'tools/hyprland_display_environment.py') }}"
            index = text.index(marker, text.index("  runtime:"))
            self.assertGreaterEqual(index, 0)
            workflow.write_text(
                text[:index]
                + "key: linura-v010-prepared-v1-unbound"
                + text[index + len(marker) :],
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("prepared runtime cache key must bind", result.stderr)

    def test_each_prepared_cache_identity_requires_both_archive_input_sources(
        self,
    ) -> None:
        for input_path in (
            "tools/arch_qualification_package_inputs.py",
            "contracts/s21-hyprland-build-environment.toml",
            "tools/hyprland_display_environment.py",
        ):
            for cache_index in range(4):
                with self.subTest(input_path=input_path, cache_index=cache_index):
                    with tempfile.TemporaryDirectory() as temp_dir:
                        root = Path(temp_dir)
                        self._copy_fixture(root)
                        workflow = (
                            root
                            / ".github/workflows/v010-shell-runtime-qualification.yml"
                        )
                        text = workflow.read_text(encoding="utf-8")
                        lines = text.splitlines(keepends=True)
                        cache_lines = [
                            i
                            for i, line in enumerate(lines)
                            if "key: linura-v010-prepared-v1-" in line
                        ]
                        self.assertEqual(len(cache_lines), 4)
                        index = cache_lines[cache_index]
                        self.assertIn(", '" + input_path + "'", lines[index])
                        lines[index] = lines[index].replace(
                            ", '" + input_path + "'", "", 1
                        )
                        workflow.write_text("".join(lines), encoding="utf-8")
                        result = self._run(root)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("cache key must bind", result.stderr)

    def test_builder_cached_base_image_must_still_be_digest_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = 'if [[ -f "$image" ]] && ! printf \'%s  %s\\n\' "$digest" "$image" | sha256sum --check --strict; then'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, 'if [[ -f "$image" ]]; then', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("digest-verify a restored official base image", result.stderr)

    def test_official_base_image_cache_requires_stable_prerequisite_paths(self) -> None:
        for marker in (
            "path: ${{ env.LINURA_VM_BASE_DIR }}/arch-v010-shell.qcow2",
            'image="$LINURA_VM_BASE_DIR/arch-v010-shell.qcow2"',
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                workflow = (
                    root / ".github/workflows/v010-shell-runtime-qualification.yml"
                )
                text = workflow.read_text(encoding="utf-8")
                self.assertIn(marker, text)
                workflow.write_text(
                    text.replace(
                        marker, marker.replace("LINURA_VM_BASE_DIR", "LINURA_VM_DIR"), 1
                    ),
                    encoding="utf-8",
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "base image" if marker.startswith("image=") else "base-image",
                    result.stderr,
                )

    def test_official_base_cache_verifies_bytes_and_preserves_run_isolation(
        self,
    ) -> None:
        workflow = (
            ROOT / ".github/workflows/v010-shell-runtime-qualification.yml"
        ).read_text(encoding="utf-8")
        step = workflow.split(
            "- name: Download and verify official Arch base image", 1
        )[1].split("\n      - name:", 1)[0]
        script = textwrap.dedent(step.split("run: |\n", 1)[1])
        payload = b"verified official base image"
        digest = hashlib.sha256(payload).hexdigest()
        for state in ("hit", "miss", "corrupt", "symlink", "retained", "bad-download"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                cache, run, work, commands = (
                    root / name for name in ("cache", "run", "work", "bin")
                )
                for path in (cache, run, work, commands):
                    path.mkdir(mode=0o700)
                cached = cache / "arch-v010-shell.qcow2"
                destination = run / cached.name
                image_fixture = root / "official.qcow2"
                image_fixture.write_bytes(
                    b"invalid download" if state == "bad-download" else payload
                )
                if state == "symlink":
                    cached.symlink_to(image_fixture)
                elif state not in ("miss", "bad-download"):
                    cached.write_bytes(
                        b"corrupt cache" if state == "corrupt" else payload
                    )
                if state == "retained":
                    destination.write_bytes(b"retained guest")
                curl = commands / "curl"
                curl.write_text(
                    f"#!{sys.executable}\n"
                    "import os, pathlib, shutil, sys\n"
                    "assert sys.argv[-1] == os.environ['BASE_IMAGE_DOWNLOAD_URL']\n"
                    "shutil.copyfile(os.environ['MOCK_IMAGE'], sys.argv[sys.argv.index('--output') + 1])\n"
                    "with pathlib.Path(os.environ['MOCK_CALLS']).open('a') as log:\n"
                    "    log.write('IMAGE\\n')\n",
                    encoding="utf-8",
                )
                curl.chmod(0o700)
                calls = root / "calls"
                result = subprocess.run(
                    ["bash", "-c", script],
                    env={
                        **os.environ,
                        "PATH": f"{commands}:{os.environ['PATH']}",
                        "LINURA_VM_BASE_DIR": str(cache),
                        "LINURA_VM_DIR": str(run),
                        "LINURA_WORK_DIR": str(work),
                        "GITHUB_ENV": str(root / "env"),
                        "BASE_IMAGE_URL": "https://fixture.invalid/official.qcow2",
                        "BASE_IMAGE_CHECKSUM_URL": "https://fixture.invalid/official.qcow2.SHA256",
                        "BASE_IMAGE_DOWNLOAD_URL": "https://fixture.invalid/archive/official.qcow2",
                        "BASE_IMAGE_SHA256": digest,
                        "MOCK_IMAGE": str(image_fixture),
                        "MOCK_CALLS": str(calls),
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if state in ("symlink", "retained", "bad-download", "corrupt"):
                    self.assertNotEqual(result.returncode, 0)
                    if state == "retained":
                        self.assertEqual(destination.read_bytes(), b"retained guest")
                    else:
                        self.assertFalse(destination.exists())
                    if state == "bad-download":
                        self.assertFalse(cached.exists())
                        self.assertEqual(list(cache.iterdir()), [])
                    if state == "corrupt":
                        self.assertEqual(cached.read_bytes(), b"corrupt cache")
                        self.assertFalse(calls.exists())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(destination.read_bytes(), payload)
                    self.assertEqual(cached.read_bytes(), payload)
                    self.assertNotEqual(destination.stat().st_ino, cached.stat().st_ino)
                    self.assertEqual(calls.exists(), state == "miss")
                    if calls.exists():
                        self.assertEqual(calls.read_text().splitlines(), ["IMAGE"])

    def test_prepared_substrate_copy_steps_preserve_existing_destinations(self) -> None:
        workflow = (
            ROOT / ".github/workflows/v010-shell-runtime-qualification.yml"
        ).read_text(encoding="utf-8")
        for step_name in (
            "Stage restored prepared substrate into private run",
            "Stage verified prepared substrate in stable prerequisite cache",
            "Stage prepared substrate into private runtime namespace",
        ):
            with (
                self.subTest(step=step_name),
                tempfile.TemporaryDirectory() as temp_dir,
            ):
                root = Path(temp_dir)
                base, run = root / "base", root / "run"
                base.mkdir()
                run.mkdir()
                source, destination = (
                    (run, base) if "stable prerequisite" in step_name else (base, run)
                )
                name = "arch-v010-shell-prepared.qcow2"
                (source / name).write_bytes(b"verified prerequisite")
                (destination / name).write_bytes(b"retained output")
                step = workflow.split(f"- name: {step_name}", 1)[1].split(
                    "\n      - name:", 1
                )[0]
                script = textwrap.dedent(step.split("run: |\n", 1)[1])
                result = subprocess.run(
                    ["bash", "-c", script],
                    env={
                        **os.environ,
                        "LINURA_VM_BASE_DIR": str(base),
                        "LINURA_VM_DIR": str(run),
                    },
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((destination / name).read_bytes(), b"retained output")

    def test_substrate_must_include_pipewire_audio_support(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            substrate = root / "contracts/v010-shell-runtime-substrate.toml"
            text = substrate.read_text(encoding="utf-8")
            marker = '  "pipewire-audio",\n'
            self.assertIn(marker, text)
            substrate.write_text(text.replace(marker, "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("runtime_packages", result.stderr)

    def test_prepared_substrate_builder_must_install_contract_package_set(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            builder = root / "qualification/v010/shell-runtime/prepare-substrate.sh"
            text = builder.read_text(encoding="utf-8")
            marker = "pacman_sync=-Syu"
            self.assertIn(marker, text)
            builder.write_text(
                text.replace(marker, "pacman_sync=-S", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "prepared substrate builder missing fail-closed invariant",
                result.stderr,
            )

    def test_sdk_requires_pinned_repository_preflight_and_no_second_refresh(
        self,
    ) -> None:
        for old, new in (
            (
                '--ssh-key "$ssh_key" --phase repositories',
                '--ssh-key "$ssh_key" --phase dependencies',
            ),
            ("pacman_sync=-Su\n", "pacman_sync=-Syu\n"),
            ("pacman $pacman_sync --noconfirm", "pacman -Syu --noconfirm"),
        ):
            with self.subTest(old=old), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                builder = root / "qualification/v010/shell-runtime/prepare-substrate.sh"
                text = builder.read_text(encoding="utf-8")
                self.assertIn(old, text)
                builder.write_text(text.replace(old, new, 1), encoding="utf-8")
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "prepared substrate builder missing fail-closed invariant",
                    result.stderr,
                )

    def test_prepared_substrate_package_targets_require_option_terminator(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            builder = root / "qualification/v010/shell-runtime/prepare-substrate.sh"
            text = builder.read_text(encoding="utf-8")
            marker = "--disable-download-timeout -- $RUNTIME_PACKAGES"
            self.assertIn(marker, text)
            builder.write_text(
                text.replace(marker, "--disable-download-timeout $RUNTIME_PACKAGES", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "prepared substrate builder missing fail-closed invariant",
                result.stderr,
            )

    def test_runtime_package_evidence_must_include_pipewire_audio_support(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "vulkan-swrast pipewire pipewire-audio wireplumber networkmanager sqlite"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    "vulkan-swrast pipewire wireplumber networkmanager sqlite",
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pipewire-audio", result.stderr)

    def test_pipewire_fixture_must_be_declarative_and_daemon_owned(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            self.assertIn("context.objects = [", text)
            self.assertIn("factory.name = support.null-audio-sink", text)
            self.assertIn("monitor.channel-volumes = true", text)
            self.assertIn("monitor.passthrough = true", text)
            self.assertIn("adapter.auto-port-config = {", text)
            self.assertIn("node.param.Props = {", text)
            self.assertIn("channelVolumes = [ 0.064 0.064 ]", text)
            self.assertNotIn("pw-cli create-node adapter", text)
            script.write_text(
                text.replace("context.objects = [", "context.objects_disabled = [", 1)
                + "\npw-cli create-node adapter\n",
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("daemon-owned declarative context.objects", result.stderr)

    def test_pipewire_fixture_must_be_installed_before_pipewire_starts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            fixture = "context.objects = ["
            start = "systemctl --user start pipewire.service"
            self.assertLess(text.index(fixture), text.index(start))
            script.write_text(
                text.replace(fixture, "context.objects_disabled = [", 1)
                + "\ncontext.objects = [\n",
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must be installed before PipeWire starts", result.stderr)

    def test_pipewire_fixture_must_enable_monitor_channel_volumes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "      monitor.channel-volumes = true\n"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("monitor.channel-volumes = true", result.stderr)

    def test_pipewire_fixture_must_expose_mixer_controllable_props(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = """      node.param.Props = {
        mute = false
        channelVolumes = [ 0.064 0.064 ]
      }
"""
            self.assertIn(marker, text)
            script.write_text(text.replace(marker, "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("node.param.Props = {", result.stderr)

    def test_prepared_substrate_builder_must_sanitize_guest_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            builder = root / "qualification/v010/shell-runtime/prepare-substrate.sh"
            text = builder.read_text(encoding="utf-8")
            marker = "cloud-init clean --logs --seed"
            self.assertIn(marker, text)
            builder.write_text(
                text.replace(marker, "cloud-init clean", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "prepared substrate builder missing fail-closed invariant",
                result.stderr,
            )

    def test_prepared_substrate_vm_inputs_stay_in_vm_storage(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            builder = root / "qualification/v010/shell-runtime/prepare-substrate.sh"
            text = builder.read_text(encoding="utf-8")
            marker = 'guest_image="$vm_root/substrate-guest.qcow2"'
            self.assertIn(marker, text)
            builder.write_text(
                text.replace(
                    marker, 'guest_image="$work_root/substrate-guest.qcow2"', 1
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "prepared substrate builder missing fail-closed invariant",
                result.stderr,
            )

    def test_pipewire_fixture_must_discover_identity_without_production_helper(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "pipewire_fixture_identity()"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "audio_snapshot()", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("PipeWire fixture readiness stages", result.stderr)

    def test_pipewire_fixture_must_establish_props_before_helper_observation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'pw-cli set-param "$qualification_sink_id" Props'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'printf "Props not established"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pw-cli set-param", result.stderr)

    def test_pipewire_fixture_must_verify_props_in_retained_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'pw-cli enum-params "$qualification_sink_id" Props > "$evidence_root/pipewire-fixture-props.txt"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    'pw-cli enum-params "$qualification_sink_id" Props >/dev/null',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pipewire-fixture-props.txt", result.stderr)

    def test_pipewire_fixture_must_wait_for_wireplumber_mixer_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'wpctl get-volume "$qualification_sink_id"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "true # mixer readiness bypassed", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("wpctl get-volume", result.stderr)

    def test_qualified_runtime_must_not_use_wpctl_for_volume_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            script.write_text(
                text + '\nwpctl set-volume "$qualification_sink_id" 50%\n',
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must not use wpctl set-volume", result.stderr)

    def test_pipewire_fixture_failure_must_retain_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = '} > "$evidence_root/pipewire-fixture-diagnostics.txt" 2>&1'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    '} > "$evidence_root/discarded-pipewire-diagnostics.txt" 2>&1',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pipewire-fixture-diagnostics.txt", result.stderr)

    def test_runtime_must_not_cache_qualification_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            workflow.write_text(
                workflow.read_text(encoding="utf-8")
                + "\n# linura-v010-evidence-cache\n",
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "must not cache evidence or Linura build outputs", result.stderr
            )

    def test_parent_contract_and_runtime_must_remain_parallel(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "  shell-runtime:\n    name: v0.10 shell runtime qualification\n"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, marker + "    needs: contract\n", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("parallel independent gates", result.stderr)

    def test_runtime_cargo_cache_must_not_include_target_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "          namespace: canonical-ci\n"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, marker + "          path: target\n", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Linura build outputs", result.stderr)

    def test_mutable_latest_arch_image_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            contract = root / "contracts/v010-shell-runtime-qualification.toml"
            text = contract.read_text(encoding="utf-8")
            text = text.replace(
                "images/v20260915.594445/Arch-Linux-x86_64-cloudimg-20260915.594445.qcow2",
                "images/latest/Arch-Linux-x86_64-cloudimg.qcow2",
            )
            contract.write_text(text, encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("version-addressed", result.stderr)

    def test_vm_launcher_cannot_drop_virtio_gpu(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
            text = launcher.read_text(encoding="utf-8")
            marker = "-device virtio-gpu-pci"
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "-device graphical-device-omitted", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("virtio-gpu-pci", result.stderr)

    def test_s21_headless_profile_cannot_drop_disposal_resource_or_transport_guards(
        self,
    ) -> None:
        for marker in (
            '[[ "$acceleration" == kvm && -n "$qmp_socket" && "$persistent" -eq 0 &&',
            '"$memory" == 6144 && "$cpus" == 4 ]]',
            'timeout --kill-after=1s 2s "$qemu" -display help',
            'if [[ "$mode" != s21-display && -n "$display_bus_socket" ]]; then',
            'check-socket "$display_bus_socket"',
            'display_args=(-display "dbus,addr=unix:path=$display_bus_socket,gl=off")',
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
                text = launcher.read_text(encoding="utf-8")
                self.assertIn(marker, text)
                launcher.write_text(
                    text.replace(marker, "removed-s21-profile-guard", 1),
                    encoding="utf-8",
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("bounded persistence contract", result.stderr)

    def test_vm_launcher_cannot_drift_qualification_nic_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
            text = launcher.read_text(encoding="utf-8")
            marker = "mac=$nic_mac"
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "mac=52:54:00:12:34:57", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("mac=$nic_mac", result.stderr)

    def test_cloud_init_network_cannot_drift_from_qualification_nic(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = 'macaddress: "$QUALIFICATION_NIC_MAC"'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, 'name: "en*"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('macaddress: "$QUALIFICATION_NIC_MAC"', result.stderr)

    def test_runtime_requires_installed_original_login_backlight_probe(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            for marker in (
                "provision-native-session.py --backlight-absence",
                "check-native-session.py --backlight-absence",
                '--storage-inventory --qmp-socket "$native_input_socket"',
                "-p linura-authorityd --example s21-storage-observer",
                'artifacts / "s21-storage-observer.sha256"',
                'artifacts / "s21-reference-observer.sha256"',
                "--example s21-reference-observer",
                'or storage["observer_sha256"] != storage_digest',
                'or storage["reference_sha256"] != reference_digest',
                "or reference_digest == storage_digest",
                'or storage["reference_cycle"] != ["absent", "held-before-start", "absent"]',
                'or storage["device_policy"] != ["allowed", "denied-existing-readable"]',
                'or storage["usb_defaults"] != "automatic"',
                'or storage["queued_transfer"] != ["mapped-after-close", "receive-denied"]',
                'or len(storage["inventory_bindings"]) != 2',
                'or storage["inventory_bindings"][0] == storage["inventory_bindings"][1]',
                'or storage["strict_mount_view"] not in ("stack-denied", "unstacked")',
                'or storage["base_policies_observed"] is not True',
                'or storage["pinned_replacement_refused"] is not True',
                'or storage["raw_lock_cycle"] != ["clear", "busy", "clear"]',
                'or storage["raw_open_cycle"] != ["quiet", "unlocked-open", "locked", "closed-veto"]',
                'or storage["foreign_open_cycle"] != ["quiet", "closed-veto"]',
                'or storage["subject"] == storage["replacement_subject"]',
                'or storage["provider_agrees"] is not True',
                'or storage["old_owner_gone"] is not True',
                'or storage["provider_owner"] == storage["replacement_owner"]',
                'or storage["provider_invocation"] == storage["replacement_invocation"]',
                'or storage["transactions_qualified"] is not False',
                'or observed["images"] != expected',
                'or observed["foreign_peer_refused"] is not True',
                'or observed["unsafe_entry_refused"] is not True',
                'or observed["outside_login_refused"] is not True',
                'or observed["polkit_challenge_required"] is not True',
                'or observed["single_use_inventory"] is not True',
                'or observed["worker_exit_refused"] is not True',
                'artifacts / "s21-backlight-images.sha256"',
                'artifacts / "s21-backlight-events.jsonl"',
                'artifacts / "s17-native-bootstrap-journal.log"',
                'artifacts / "s17-native-bootstrap.json"',
                'or observed["brightness_qualified"] is not False',
            ):
                with self.subTest(marker=marker):
                    self.assertIn(marker, text)
                    workflow.write_text(
                        text.replace(marker, "false", 1), encoding="utf-8"
                    )
                    result = self._run(root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(marker, result.stderr)

    def test_runtime_workflow_cannot_drop_guest_disk_growth_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = 'qemu-img resize "$vm_image" "${QUALIFICATION_DISK_GIB}G"'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, 'qemu-img info "$vm_image"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("qemu-img resize", result.stderr)

    def test_pinned_archive_transport_must_remain_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            builder = root / "qualification/v010/shell-runtime/prepare-substrate.sh"
            text = builder.read_text(encoding="utf-8")
            marker = "timeout --signal=TERM --kill-after=10s 720"
            self.assertIn(marker, text)
            builder.write_text(
                text.replace(marker, "sudo -n", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("kill-after=10s 720", result.stderr)

    def test_runtime_workflow_cannot_depend_on_shared_vm_harness(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "bash qualification/v010/shell-runtime/start-vm.sh"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, "python3 tools/vm.py start", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("shared disposable VM harness", result.stderr)

    def test_native_authentication_cases_and_private_hardware_input_cannot_be_skipped(
        self,
    ) -> None:
        for marker in (
            '--qmp-socket "$native_input_socket"',
            "timeout --signal=TERM --kill-after=5s 900 /usr/bin/python3 -I -S qualification/v010/session-security/qualify-native-auth.py",
            '--bootstrap "$ARTIFACT_DIR/s17-native-bootstrap.json"',
            '"$ARTIFACT_DIR/s17-native-case-digests.sha256"',
            "'sha256sum /usr/lib/linura/qualification/linura-s17-assistive-probe'",
            '> "$ARTIFACT_DIR/s17-native-assistive-binary.sha256"',
            '"$ARTIFACT_DIR/s17-native-assistive-binary.sha256" \\',
            "qualification/v010/session-security/native-assistive-fixture.py \\",
            "qualification/v010/session-security/native-assistive-probe.cpp \\",
            "qualification/v010/session-security/native-assistive-prompt.h \\",
            "qualification/v010/session-security/native-assistive-denial.h \\",
            "qualification/v010/session-security/native-assistive-denial-test.cpp \\",
            "qualification/v010/session-security/native-assistive-discovery.h \\",
            "qualification/v010/session-security/native-assistive-discovery-test.cpp \\",
            "qualification/v010/session-security/CMakeLists.txt \\",
            "timeout --signal=TERM --kill-after=5s 360 /usr/bin/python3 -I -S qualification/v010/session-security/qualify-native-suspend.py",
            '"$ARTIFACT_DIR/s17-native-suspend-digests.sha256"',
            "start-vm.sh --persistent             --mode automated",
            "for purpose in logout reboot power-off; do",
            "timeout --signal=TERM --kill-after=5s 180 /usr/bin/python3 -I -S qualification/v010/session-security/qualify-native-transition.py",
            "timeout --signal=TERM --kill-after=5s 600 /usr/bin/python3 -I -S qualification/v010/session-security/qualify-native-transition.py",
            '"$ARTIFACT_DIR/s17-native-terminating-digests.sha256"',
            'vm_directory="$(mktemp -d "$LINURA_VM_DIR/linura-s17-disk.XXXXXX")"',
            'vm_image="$vm_directory/guest.qcow2"',
            'source_archive="$LINURA_WORK_DIR/linura-source.tar.gz"',
            "install -d -o root -g root -m 0700 /run/linura-source-stage",
            "install -o root -g root -m 0600 /dev/null /run/linura-source-stage/source.tar.gz",
            "test \"$(stat -c '%u:%g:%a:%h:%F' \"$archive\")\" = '0:0:600:1:regular file'",
            'printf \'%s  %s\\n\' "$expected_sha256" "$archive" | sha256sum --check --strict',
            "--no-same-owner --no-same-permissions",
            'test -z "$(find "$source_root" -xdev \\( -type d -o -type f \\) -perm /022 -print -quit)"',
            'test -z "$(find "$source_root" -xdev \\( -type d -o -type f \\) ! -user root -print -quit)"',
            'test -z "$(find "$source_root" -xdev \\( -type d -o -type f \\) ! -group root -print -quit)"',
            'test -z "$(find "$source_root" -xdev -type l -print -quit)"',
            '--expected-source-sha "$PREPARED_IMAGE_SHA256" --phase before',
            '--expected-source-sha "$PREPARED_IMAGE_SHA256" --phase after',
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                workflow = (
                    root / ".github/workflows/v010-shell-runtime-qualification.yml"
                )
                source = workflow.read_text(encoding="utf-8")
                self.assertIn(marker, source)
                workflow.write_text(
                    source.replace(marker, "removed-native-case", 1), encoding="utf-8"
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("workflow missing", result.stderr)

    def test_each_native_phase_requires_its_own_shared_input_and_prompt_log_bindings(
        self,
    ):
        for step_name in (
            "Qualify real S17 owner authentication and retained recovery",
            "Qualify real managed S17 suspend and observe-only recovery",
            "Qualify native S17 terminating transitions without effect replay",
        ):
            markers = [
                "qualification/v010/session-security/native-assistive-fixture.py \\",
                "qualification/v010/session-security/native-assistive-probe.cpp \\",
                "qualification/v010/session-security/native-assistive-prompt.h \\",
                '"$ARTIFACT_DIR/s17-native-assistive-binary.sha256" \\',
            ]
            if "authentication" not in step_name:
                markers.append('--vm-log "$VM_LOG"')
            for marker in markers:
                with (
                    self.subTest(step=step_name, marker=marker),
                    tempfile.TemporaryDirectory() as temp_dir,
                ):
                    root = Path(temp_dir)
                    self._copy_fixture(root)
                    path = (
                        root / ".github/workflows/v010-shell-runtime-qualification.yml"
                    )
                    source = path.read_text()
                    before, step = source.split("- name: " + step_name, 1)
                    block, after = step.split("\n      - name:", 1)
                    self.assertIn(marker, block)
                    path.write_text(
                        before
                        + "- name: "
                        + step_name
                        + block.replace(marker, "removed-native-binding", 1)
                        + "\n      - name:"
                        + after
                    )
                    result = self._run(root)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("workflow missing " + step_name, result.stderr)

    def test_permission_preserving_source_extraction_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            source = workflow.read_text(encoding="utf-8")
            marker = (
                'tar --extract --gzip --file "$archive" --directory '
                '"$source_root" \\\n'
                "            --no-same-owner --no-same-permissions"
            )
            self.assertIn(marker, source)
            workflow.write_text(
                source.replace(marker, "tar -xzf /tmp/linura-source.tar.gz", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "must not preserve archive ownership or permissions", result.stderr
            )

    def test_shell_sandbox_cannot_be_weakened(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            service = (
                root
                / "qualification/v010/shell-runtime/fixtures/linura-shell-qualification.service"
            )
            text = service.read_text(encoding="utf-8")
            marker = "RestrictAddressFamilies=AF_UNIX"
            self.assertIn(marker, text)
            service.write_text(
                text.replace(marker, "RestrictAddressFamilies=AF_UNIX AF_INET", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must preserve production shell sandbox line", result.stderr)

    def test_guest_graphics_failure_diagnostics_cannot_be_dropped(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = '"$ARTIFACT_DIR/seat-drm-setup.log"'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, '"$ARTIFACT_DIR/silent-seat-setup.log"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("seat-drm-setup.log", result.stderr)

    def test_headless_seatd_contract_cannot_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "Environment=SEATD_VTBOUND=0"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, "true", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SEATD_VTBOUND=0", result.stderr)

    def test_hyprland_ipc_readiness_must_remain_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "hyprland_ipc_deadline=$((SECONDS + 45))"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "hyprland_ipc_deadline=$SECONDS", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SECONDS + 45", result.stderr)

    def test_runtime_must_exclude_drm_connector_entries_from_card_count(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = '[[ "$card_name" =~ ^card[0-9]+$ ]] || continue'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, '[[ "$card_name" == card* ]] || continue', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("^card[0-9]+$", result.stderr)

    def test_runtime_cannot_accept_an_unbound_drm_card_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'qualification_gpu_device_id="0x1050"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'qualification_gpu_device_id="0x1041"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('qualification_gpu_device_id="0x1050"', result.stderr)

    def test_seat_backend_cannot_be_weakened(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "export LIBSEAT_BACKEND=seatd"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "export LIBSEAT_BACKEND=logind", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("LIBSEAT_BACKEND=seatd", result.stderr)

    def test_seat_runtime_case_cannot_disappear(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'pass_case "seat-drm-readiness"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'echo "seat readiness omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("seat-drm-readiness", result.stderr)

    def test_required_runtime_case_cannot_disappear(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'pass_case "shell-service-restart-survival"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'echo "case omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("shell-service-restart-survival", result.stderr)

    def test_runtime_workflow_cannot_be_continue_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "    timeout-minutes: 90\n"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, marker + "    continue-on-error: true\n", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("continue-on-error:", result.stderr)

    def test_parent_v010_workflow_must_trigger_on_session_authority_sources(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = '      - "apps/linurad/**"'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, '      - "apps/unrelated/**"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("apps/linurad/**", result.stderr)

    def test_parent_v010_workflow_must_trigger_on_protocol_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = '      - "crates/linura-protocol/**"'
            self.assertIn(marker, text)
            workflow.write_text(text.replace(marker + "\n", "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("crates/linura-protocol/**", result.stderr)

    def test_production_arch_profile_must_ship_qualified_pipewire_audio(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            packages = root / "packaging/arch/archiso/packages.linura"
            lines = packages.read_text(encoding="utf-8").splitlines()
            self.assertIn("pipewire-audio", lines)
            packages.write_text(
                "\n".join(line for line in lines if line != "pipewire-audio") + "\n",
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "production Arch package contract must include pipewire-audio",
                result.stderr,
            )

    def test_parent_v010_workflow_must_cover_transitive_linurad_dependency_closure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = '      - "crates/linura-graph/**"'
            self.assertIn(marker, text)
            workflow.write_text(text.replace(marker + "\n", "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                'missing linurad local dependency trigger: "crates/linura-graph/**"',
                result.stderr,
            )

    def test_parent_v010_workflow_must_call_runtime_gate(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "uses: ./.github/workflows/v010-shell-runtime-qualification.yml"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(
                    marker, "uses: ./.github/workflows/v09-qualification.yml", 1
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("parent qualification workflow", result.stderr)

    def test_vm_launcher_must_pin_qualification_gpu_pci_slot(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
            text = launcher.read_text(encoding="utf-8")
            marker = (
                "pcie-root-port,id=linura-qualification-gpu-port,"
                "bus=pcie.0,addr=0x2,chassis=1"
            )
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(
                    marker, "pcie-root-port,id=linura-qualification-gpu-port", 1
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bus=pcie.0,addr=0x2", result.stderr)

    def test_vm_gpu_must_preserve_display_resources_across_suspend(self) -> None:
        for before, after in (
            ("x-pcie-pm-no-soft-reset=on", "x-pcie-pm-no-soft-reset=off"),
            ("bus=linura-qualification-gpu-port", "bus=pcie.0"),
        ):
            with self.subTest(after=after), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
                original = launcher.read_text(encoding="utf-8")
                self.assertIn(before, original)
                launcher.write_text(
                    original.replace(before, after, 1), encoding="utf-8"
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("x-pcie-pm-no-soft-reset=on", result.stderr)

    def test_gpu_power_management_preflight_cannot_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            original = script.read_text(encoding="utf-8")
            marker = '"$source_root/qualification/v010/shell-runtime/check-gpu-pm.py"'
            self.assertIn(marker, original)
            script.write_text(
                original.replace(marker, '"/bin/true"', 1), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("check-gpu-pm.py", result.stderr)

    def test_gpu_identity_contract_cannot_drift_from_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            contract = root / "contracts/v010-shell-runtime-qualification.toml"
            text = contract.read_text(encoding="utf-8")
            marker = 'vm_gpu_device_id = "0x1050"'
            self.assertIn(marker, text)
            contract.write_text(
                text.replace(marker, 'vm_gpu_device_id = "0x1041"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("vm_gpu_device_id", result.stderr)

    def test_vm_launcher_must_disable_implicit_vga(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
            text = launcher.read_text(encoding="utf-8")
            marker = "-vga none"
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "-vga std", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bounded graphical VM contract: -vga none", result.stderr)

    def test_seat_setup_pipeline_status_must_be_snapshotted_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = 'seat_setup_pipeline_status=("${PIPESTATUS[@]}")'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(
                    marker,
                    'seat_setup_status="${PIPESTATUS[0]}"\n'
                    '          seat_setup_tee_status="${PIPESTATUS[1]}"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("seat_setup_pipeline_status", result.stderr)

    def test_controller_adapter_must_use_quickshell_root_import(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = root / "apps/linura-shell/qualification-controller.qml"
            text = controller.read_text(encoding="utf-8")
            marker = "import qs.integrations.xdg as Xdg"
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(
                    marker,
                    'import "../../../../apps/linura-shell/integrations/xdg" as Xdg',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("qs.integrations.xdg", result.stderr)

    def test_palette_adapter_must_use_quickshell_root_import(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = root / "apps/linura-shell/qualification-palette.qml"
            text = palette.read_text(encoding="utf-8")
            marker = 'import "plugins/command-palette" as Palette'
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(
                    marker,
                    'import "../../../../apps/linura-shell/plugins/command-palette" as Palette',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("plugins/command-palette", result.stderr)

    def test_qualification_service_must_launch_shell_root_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            service = (
                root
                / "qualification/v010/shell-runtime/fixtures/linura-shell-qualification.service"
            )
            text = service.read_text(encoding="utf-8")
            marker = (
                "ExecStart=/usr/bin/quickshell -n -p "
                "/opt/linura-source/apps/linura-shell/qualification-controller.qml"
            )
            self.assertIn(marker, text)
            service.write_text(
                text.replace(
                    marker,
                    "ExecStart=/usr/bin/quickshell -n -p "
                    "/opt/linura-source/qualification/v010/shell-runtime/controller-runtime",
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("raw qualification entrypoint", result.stderr)

    def test_ipc_readiness_must_fail_closed_when_service_exits(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'fail "$service_name exited before publishing $target"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "return 0", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exited before publishing", result.stderr)

    def test_qualification_entrypoints_must_have_distinct_shell_ids(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = root / "apps/linura-shell/qualification-palette.qml"
            text = palette.read_text(encoding="utf-8")
            marker = "//@ pragma ShellId linura-qualification-palette"
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(
                    marker,
                    "//@ pragma ShellId linura-qualification-controller",
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("linura-qualification-palette", result.stderr)

    def test_tcg_qt_quick_backend_cannot_drift_from_software(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            contract = root / "contracts/v010-shell-runtime-qualification.toml"
            text = contract.read_text(encoding="utf-8")
            marker = 'qt_quick_backend = "software"'
            self.assertIn(marker, text)
            contract.write_text(
                text.replace(marker, 'qt_quick_backend = "opengl"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("qt_quick_backend", result.stderr)

    def test_qualification_service_must_pin_software_scenegraph_backend(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            service = (
                root
                / "qualification/v010/shell-runtime/fixtures/linura-palette-qualification.service"
            )
            text = service.read_text(encoding="utf-8")
            marker = "Environment=QT_QUICK_BACKEND=software"
            self.assertIn(marker, text)
            service.write_text(
                text.replace(marker, "Environment=QT_QUICK_BACKEND=opengl", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("QT_QUICK_BACKEND=software", result.stderr)

    def test_panel_qualification_service_must_pin_runtime_environment(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            service = (
                root
                / "qualification/v010/shell-runtime/fixtures/linura-panel-qualification.service"
            )
            text = service.read_text(encoding="utf-8")
            marker = "Environment=QML2_IMPORT_PATH=/usr/local/lib/qt6/qml"
            self.assertIn(marker, text)
            service.write_text(
                text.replace(marker, "Environment=QML2_IMPORT_PATH=/tmp/untrusted", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "must pin the qualification runtime environment", result.stderr
            )
            self.assertIn(marker, result.stderr)

    def test_production_shell_service_cannot_pin_qualification_renderer(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            service = root / "packaging/systemd/user/linura-shell.service"
            service.write_text(
                service.read_text(encoding="utf-8")
                + "\nEnvironment=QT_QUICK_BACKEND=software\n",
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("production shell service must not pin", result.stderr)

    def test_qt_quick_rendering_evidence_cannot_be_dropped(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'qt_quick_rendering_file="$evidence_root/qt-quick-rendering.env"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker, 'qt_quick_rendering_file="/tmp/unbound-rendering.env"', 1
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("qt-quick-rendering.env", result.stderr)

    def test_palette_ipc_failures_must_emit_service_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'fail "palette IPC call failed with status $status: $*"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'return "$status"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("palette IPC call failed", result.stderr)

    def test_panel_qualification_must_activate_real_controls(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            fixture = root / "apps/linura-shell/qualification-panel.qml"
            text = fixture.read_text(encoding="utf-8")
            marker = "workstationPanel.activateQuickSettingsControl(0)"
            self.assertIn(marker, text)
            fixture.write_text(
                text.replace(
                    marker,
                    "workstationPanel.quickSettingsRequested(Quickshell.screens[0])",
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "workstation panel runtime fixture must activate real production controls",
                result.stderr,
            )
            self.assertIn(
                "workstation panel runtime fixture must not emit product output signals directly",
                result.stderr,
            )

    def test_panel_qualification_must_request_real_keyboard_focus(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            fixture = root / "apps/linura-shell/qualification-panel.qml"
            text = fixture.read_text(encoding="utf-8")
            marker = "onPressed: workstationPanel.focusPanel(0)"
            self.assertIn(marker, text)
            fixture.write_text(
                text.replace(marker, "onPressed: {}", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "workstation panel runtime fixture must activate real production controls",
                result.stderr,
            )

    def test_runtime_must_prove_keyboard_entry_focus(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "hyprctl dispatch global linura:workstationPanel >/dev/null"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, ":", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_runtime_must_snapshot_keyboard_focus_before_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = (
                'panel_keyboard_entry_focused="$(checked_panel_call '
                'linura.panel-qualification panelKeyboardEntryFocused)"'
            )
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'panel_keyboard_entry_focused="true"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_runtime_evidence_binder_must_validate_keyboard_focus_snapshot(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = '"keyboard_entry_focused",'
            self.assertEqual(text.count(marker), 1)
            workflow.write_text(
                text.replace(marker, '"keyboard_entry_focus_omitted",', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_runtime_must_invoke_instantiated_panel_controls(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = (
                'panel_quick_settings_activated="$(checked_panel_call '
                'linura.panel-qualification activateQuickSettingsControl)"'
            )
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    'panel_quick_settings_activated="true"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_runtime_must_measure_instantiated_panel_window(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = (
                'panel_window_count="$(checked_panel_call '
                'linura.panel-qualification panelWindowCount)"'
            )
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    'panel_window_count="$(checked_panel_call '
                    'linura.panel-qualification screenCount)"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_runtime_compositor_reservation_must_preserve_edge_order(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "ok = values == [0, 56, 0, 0]"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    "ok = sorted(values) == [0, 0, 0, 56]",
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_runtime_must_retain_compositor_panel_reservation_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'panel_hyprland_monitors="$evidence_root/workstation-panel-monitors.json"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    'panel_hyprland_monitors="$evidence_root/discarded-panel-monitors.json"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("workstation-panel-monitors.json", result.stderr)

    def test_workstation_status_runtime_evidence_cannot_disappear(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'wait_until "workstation status clock advancement" panel_status_advanced'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'echo "status advancement omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_workstation_tray_popup_must_remain_visible_after_keyboard_handoff(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'fail "workstation tray overflow did not remain visible after keyboard handoff"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'echo "tray persistence check omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_workstation_tray_diagnostic_ipc_must_reach_instantiated_panel(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/qualification-panel.qml"
            content = panel.read_text(encoding="utf-8")
            marker = "function trayOverflowReadinessState(index: int): string"
            self.assertIn(marker, content)
            panel.write_text(
                content.replace(
                    marker, "function missingReadinessState(index: int): string", 1
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "workstation tray runtime diagnostic IPC missing", result.stderr
            )

    def test_workstation_tray_parent_native_focus_cannot_be_skipped(self) -> None:
        markers = (
            'wait_until "workstation tray parent native keyboard focus" panel_keyboard_focus_ready',
            'wait_until "workstation tray reopen cycle $panel_tray_cycle parent native keyboard focus" panel_keyboard_focus_ready',
        )
        for marker in markers:
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
                content = script.read_text(encoding="utf-8")
                self.assertIn(marker, content)
                script.write_text(
                    content.replace(marker, 'echo "parent native focus omitted"', 1),
                    encoding="utf-8",
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(marker, result.stderr)

    def test_workstation_tray_parent_native_focus_must_precede_popup_opening(
        self,
    ) -> None:
        stages = (
            (
                'wait_until "workstation tray parent native keyboard focus" panel_keyboard_focus_ready',
                "panel_tray_open_by_keyboard\npanel_tray_overflow_visible() {",
            ),
            (
                'wait_until "workstation tray reopen cycle $panel_tray_cycle parent native keyboard focus" panel_keyboard_focus_ready',
                '    panel_tray_open_by_keyboard\n    wait_until "workstation tray reopen cycle $panel_tray_cycle visibility"',
            ),
        )
        for readiness, opening in stages:
            with (
                self.subTest(readiness=readiness),
                tempfile.TemporaryDirectory() as temp_dir,
            ):
                root = Path(temp_dir)
                self._copy_fixture(root)
                script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
                content = script.read_text(encoding="utf-8")
                self.assertIn(readiness, content)
                self.assertIn(opening, content)
                content = content.replace(readiness + "\n", "", 1)
                script.write_text(
                    content.replace(opening, opening + "\n" + readiness, 1),
                    encoding="utf-8",
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "tray keyboard opening must wait for parent native focus",
                    result.stderr,
                )

    def test_workstation_tray_native_keyboard_press_and_release_are_required(
        self,
    ) -> None:
        for marker in (
            'native_input_send "$panel_tray_input_mode"',
            "focusTrayOverflowButtonControl",
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
                content = script.read_text(encoding="utf-8")
                self.assertIn(marker, content)
                script.write_text(
                    content.replace(marker, "qualification-input-omitted", 1),
                    encoding="utf-8",
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(marker, result.stderr)

    def test_workstation_tray_activation_requires_a_real_client_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            before = script.read_text(encoding="utf-8")
            marker = "count == panel_tray_open_count_before + 1"
            self.assertIn(marker, before)
            script.write_text(before.replace(marker, "count >= 0", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_workstation_native_input_behavior_cannot_be_replaced_by_static_proof(
        self,
    ) -> None:
        for marker in (
            'wait_until "workstation tray opener settled native keyboard focus" panel_tray_opener_focus_ready',
            "panel_tray_open_by_keyboard hold",
            'wait_until "workstation tray observed held-key repeats" panel_tray_held_key_ready',
            "native_input_send release",
            "native_input_send escape",
            'python3 "$source_root/tools/verify_tray_keyboard.py"',
            'wait "$native_input_pid" || fail',
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
                text = script.read_text(encoding="utf-8")
                self.assertIn(marker, text)
                script.write_text(
                    text.replace(marker, "input-behavior-omitted", 1), encoding="utf-8"
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("native tray behavioral qualification", result.stderr)

    def test_workstation_repeated_run_evidence_is_retained_separately(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            path = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = path.read_text(encoding="utf-8")
            marker = "artifact-name: linura-v010-shell-runtime-${{ inputs.source_sha || github.sha }}-attempt-${{ github.run_attempt }}"
            self.assertIn(marker, text)
            path.write_text(
                text.replace(
                    marker, marker.replace("-attempt-${{ github.run_attempt }}", ""), 1
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("native tray evidence gate", result.stderr)

    def test_workstation_tray_virtual_keyboard_is_pinned_in_substrate(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            substrate = root / "contracts/v010-shell-runtime-substrate.toml"
            before = substrate.read_text(encoding="utf-8")
            marker = '  "wayland",\n'
            self.assertIn(marker, before)
            substrate.write_text(before.replace(marker, "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("runtime_packages drifted", result.stderr)

    def test_workstation_tray_held_keyboard_input_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            source = script.read_text(encoding="utf-8")
            marker = 'native_input_send "$panel_tray_input_mode"'
            self.assertIn(marker, source)
            script.write_text(
                source.replace(marker, "wtype -P space -s 80 -p space -s 200", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "native tray activation must use one press-release without a held key",
                result.stderr,
            )

    def test_workstation_tray_initial_focus_cannot_be_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            content = script.read_text(encoding="utf-8")
            marker = 'wait_until "initial workstation tray overflow keyboard focus" panel_tray_overflow_initial_ready'
            self.assertIn(marker, content)
            script.write_text(
                content.replace(marker, 'echo "initial focus omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_workstation_tray_reopened_delegate_must_be_ready_before_activation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'wait_until "reopened workstation tray overflow delegate readiness" panel_tray_overflow_entry_ready'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'echo "delegate readiness omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_workstation_tray_repeated_reopen_and_focus_retention_cannot_disappear(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            source = script.read_text(encoding="utf-8")
            marker = "for panel_tray_cycle in 1 2 3; do"
            self.assertIn(marker, source)
            script.write_text(
                source.replace(marker, "for panel_tray_cycle in; do", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_workstation_tray_timeout_reports_popup_and_focus_state(self) -> None:
        script = (
            ROOT / "qualification/v010/shell-runtime/run-shell-runtime.sh"
        ).read_text(encoding="utf-8")
        self.assertIn("trayOverflowReadinessState 4", script)
        self.assertIn("panel_overflow_ready_attempts % 20 == 0", script)

    def test_workstation_tray_runtime_interactions_cannot_disappear(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'panel_tray_overflow_activated="$(checked_panel_call linura.panel-qualification activateTrayOverflowControl 4)"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'panel_tray_overflow_activated="true"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_workstation_tray_runtime_menu_interaction_cannot_disappear(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'panel_tray_inline_menu_activated="$(checked_panel_call linura.panel-qualification activateTrayInlineControl 1)"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'panel_tray_inline_menu_activated="true"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_workstation_tray_runtime_fixture_contains_menu_only_item(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            fixture = root / "apps/linura-shell/qualification-panel.qml"
            text = fixture.read_text(encoding="utf-8")
            for marker in (
                "property bool hasMenu: true",
                "property bool onlyMenu: true",
            ):
                self.assertIn(marker, text)
                changed = text.replace(marker, marker.replace("true", "false"), 1)
                fixture.write_text(changed, encoding="utf-8")
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(marker, result.stderr)
                fixture.write_text(text, encoding="utf-8")

    def test_level_c_monitor_capture_cannot_retain_raw_hyprland_payload(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = script.read_text(encoding="utf-8")
            marker = 'hyprctl monitors -j | python3 "$source_root/tools/workstation_acceptance.py" sanitize-monitors'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "hyprctl monitors -j", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("sanitize Hyprland monitor evidence", result.stderr)

    def test_workstation_tray_status_manifest_validation_cannot_disappear(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "workstation tray action evidence did not record both primary activations"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, "workstation tray action validation omitted", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_quick_settings_runtime_case_cannot_disappear(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'pass_case "quick-settings-session1-volume-effect"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'echo "authority path omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("quick-settings-session1-volume-effect", result.stderr)

    def test_precondition_drift_must_atomically_bind_second_draft(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = (
                'wait_until "bound fresh Quick Settings precondition-drift draft" '
                "quick_settings_bind_drift_draft\n"
            )
            self.assertIn(marker, text)
            script.write_text(text.replace(marker, "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "bound fresh Quick Settings precondition-drift draft", result.stderr
            )

    def test_precondition_drift_must_not_split_readiness_from_draft_binding(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "quick_settings_bind_drift_draft() {"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "quick_settings_ready_for_drift() {", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "precondition-drift qualification must retry atomic draft binding",
                result.stderr,
            )

    def test_quick_settings_runtime_fixture_must_import_quickshell_io(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            fixture = root / "apps/linura-shell/qualification-quick-settings.qml"
            text = fixture.read_text(encoding="utf-8")
            marker = "import Quickshell.Io\n"
            self.assertIn(marker, text)
            fixture.write_text(text.replace(marker, "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("import Quickshell.Io", result.stderr)

    def test_quick_settings_service_must_own_quickshell_runtime_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            service = (
                root
                / "qualification/v010/shell-runtime/fixtures/linura-quick-settings-qualification.service"
            )
            text = service.read_text(encoding="utf-8")
            marker = "RuntimeDirectory=quickshell\n"
            self.assertIn(marker, text)
            service.write_text(text.replace(marker, "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bounded Quickshell runtime directory", result.stderr)

    def test_exact_source_runtime_must_not_reinstall_arch_substrate(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            runtime_index = text.index("  runtime:")
            workflow.write_text(
                text[:runtime_index]
                + text[runtime_index:].replace(
                    "Verify prepared runtime substrate before boot",
                    "Verify prepared runtime substrate before boot\n        run: pacman -Syu",
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "must not rebuild the prepared Arch package substrate", result.stderr
            )

    def test_runtime_prepared_restore_must_fail_closed_on_cache_miss(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "          fail-on-cache-miss: true\n"
            self.assertIn(marker, text)
            index = text.index(marker, text.index("  runtime:"))
            workflow.write_text(
                text[:index] + text[index + len(marker) :], encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "fail closed if prepared substrate is unavailable", result.stderr
            )

    def test_runtime_cannot_boot_prepared_substrate_persistently(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = '--image "$VM_IMAGE"'
            self.assertIn(marker, text)
            runtime_index = text.index("  runtime:")
            runtime_text = text[runtime_index:]
            runtime_text = runtime_text.replace(marker, "--persistent " + marker, 1)
            workflow.write_text(text[:runtime_index] + runtime_text, encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("snapshot/disposable", result.stderr)

    def test_s17_persistent_boot_cannot_substitute_the_cached_prepared_image(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            source = workflow.read_text(encoding="utf-8")
            marker = '--image "$VM_IMAGE"'
            self.assertEqual(source.count(marker), 2)
            workflow.write_text(
                source.replace(marker, '--image "$PREPARED_IMAGE"', 1), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("snapshot/disposable", result.stderr)

    def test_quick_settings_runtime_fixture_cannot_replace_real_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            fixture = root / "apps/linura-shell/qualification-quick-settings.qml"
            text = fixture.read_text(encoding="utf-8")
            marker = "AudioSessionController {"
            self.assertIn(marker, text)
            fixture.write_text(
                text.replace(marker, "QtObject { // FakeAudio", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("real production binding", result.stderr)

    def test_exact_source_linurad_build_cannot_be_omitted(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = (
                'cargo build --workspace --release --locked --target "$RELEASE_TARGET"'
            )
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, 'echo "linurad build omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_release_compatible_build_envelope_cannot_be_weakened(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "RUSTFLAGS=--remap-path-prefix=%s=/workspace"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, "RUSTFLAGS=", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_runtime_must_assert_durable_audit_filesystem_and_schema_hardening(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = '[[ "$audit_mode" == "600" ]]'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, '[[ -n "$audit_mode" ]]', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('audit_mode" == "600', result.stderr)

    def test_runtime_must_bind_durable_transient_audit_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "SELECT count(*) FROM transient_effect_audit"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "SELECT 0", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("all four durable-audit count checkpoints", result.stderr)

    def test_runtime_must_prove_service_loss_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'pass_case "quick-settings-service-loss-fail-closed"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'echo "service-loss proof omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("quick-settings-service-loss-fail-closed", result.stderr)

    def test_quick_settings_service_keeps_production_shell_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            service = (
                root
                / "qualification/v010/shell-runtime/fixtures/linura-quick-settings-qualification.service"
            )
            text = service.read_text(encoding="utf-8")
            marker = "NoNewPrivileges=yes"
            self.assertIn(marker, text)
            service.write_text(
                text.replace(marker, "NoNewPrivileges=no", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("preserve production shell sandbox", result.stderr)

    def test_runtime_versions_must_use_installed_systemctl_interface(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "systemctl --version"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "systemd --version", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("systemctl --version", result.stderr)

    def test_ui_module_linkage_evidence_cannot_be_optionalized(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            contract = root / "contracts/v010-shell-runtime-qualification.toml"
            text = contract.read_text(encoding="utf-8")
            marker = "ui_module_linkage_required = true"
            self.assertIn(marker, text)
            contract.write_text(
                text.replace(marker, "ui_module_linkage_required = false", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ui_module_linkage_required", result.stderr)

    def test_runtime_must_prove_ui_plugin_dependency_closure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'ldd "$ui_plugin" > "$ui_linkage_file"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, ': > "$ui_linkage_file"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("ui_linkage_file", result.stderr)

    def test_runtime_substrate_must_install_pipewire_audio_support_explicitly(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            substrate = root / "contracts/v010-shell-runtime-substrate.toml"
            text = substrate.read_text(encoding="utf-8")
            marker = '  "pipewire-audio",\n'
            self.assertIn(marker, text)
            substrate.write_text(text.replace(marker, "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("runtime_packages drifted", result.stderr)

    def test_runtime_must_prove_host_root_owned_exact_audio_helper(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            self.assertIn('audio_helper_uid="$(stat -c \'%u\' "$audio_helper")"', text)
            self.assertIn('audio_helper_gid="$(stat -c \'%g\' "$audio_helper")"', text)
            self.assertIn(
                '[[ "$audio_helper_uid" == "0" && "$audio_helper_gid" == "0" ]]', text
            )
            self.assertIn(
                'cmp -s "$audio_helper" "$source_root/packaging/wireplumber/linura-session-audio.lua"',
                text,
            )

    def test_pipewire_fixture_declarative_denies_comment_marker_and_cli_adapter(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            self.assertIn("context.objects = [", text)
            self.assertIn("factory.name = support.null-audio-sink", text)
            self.assertIn("monitor.channel-volumes = true", text)
            self.assertNotIn("pw-cli create-node adapter", text)
            script.write_text(
                text.replace("context.objects = [", "context.objects = [ # removed", 1)
                + "\npw-cli create-node adapter\n",
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("daemon-owned declarative context.objects", result.stderr)

    def test_pipewire_fixture_startup_rejects_reintroduced_marker(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            fixture = "context.objects = ["
            start = "systemctl --user start pipewire.service"
            self.assertLess(text.index(fixture), text.index(start))
            script.write_text(
                text.replace(fixture, "context.objects_disabled = [", 1)
                + "\ncontext.objects = [\n",
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("must be installed before PipeWire starts", result.stderr)

    def test_pipewire_fixture_diagnostic_evidence_path_cannot_change(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = '} > "$evidence_root/pipewire-fixture-diagnostics.txt" 2>&1'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    '} > "$evidence_root/discarded-pipewire-diagnostics.txt" 2>&1',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pipewire-fixture-diagnostics.txt", result.stderr)

    def test_audio_fixture_evidence_cannot_be_optionalized(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            contract = root / "contracts/v010-shell-runtime-qualification.toml"
            text = contract.read_text(encoding="utf-8")
            marker = "audio_fixture_evidence_required = true"
            self.assertIn(marker, text)
            contract.write_text(
                text.replace(marker, "audio_fixture_evidence_required = false", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("audio_fixture_evidence_required", result.stderr)

    def test_workflow_must_digest_bind_audio_fixture_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = 'quick_settings_audio_fixture = artifacts / "quick-settings-audio-fixture.txt"'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(
                    marker,
                    'quick_settings_audio_fixture = artifacts / "unbound-audio-fixture.txt"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("quick-settings-audio-fixture.txt", result.stderr)

    def test_workflow_must_digest_bind_pipewire_props_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = 'pipewire_fixture_props = artifacts / "pipewire-fixture-props.txt"'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(
                    marker,
                    'pipewire_fixture_props = artifacts / "unbound-pipewire-fixture-props.txt"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("pipewire-fixture-props.txt", result.stderr)

    def test_runtime_must_prove_bridge_plugin_dependency_closure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'ldd "$bridge_plugin" > "$bridge_linkage_file"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, ': > "$bridge_linkage_file"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bridge_linkage_file", result.stderr)

    def test_provisioning_must_reject_unresolved_bridge_plugin_dependencies(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = (
                root / "qualification/v010/shell-runtime/provision-shell-runtime.sh"
            )
            text = script.read_text(encoding="utf-8")
            marker = 'bridge_linkage="$(ldd "$bridge_plugin")"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'bridge_linkage="unchecked"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("dependency-closure proof", result.stderr)

    def test_provisioning_must_reject_unresolved_ui_plugin_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = (
                root / "qualification/v010/shell-runtime/provision-shell-runtime.sh"
            )
            text = script.read_text(encoding="utf-8")
            marker = 'ui_linkage="$(ldd "$ui_plugin")"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, 'ui_linkage="unchecked"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("dependency-closure proof", result.stderr)

    def test_session1_volume_failure_must_retain_bounded_diagnostics(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "quick-settings-session1-failure.txt"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(marker, "discarded-session1-failure.txt"),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("quick-settings-session1-failure.txt", result.stderr)

    def test_verified_effect_uses_one_atomic_ipc_snapshot(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = 'effectSnapshot 2>/dev/null)" == "ready|63|verified"'
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker,
                    'state 2>/dev/null)" == "ready"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "atomic Quick Settings verified-effect snapshot", result.stderr
            )

    def test_session1_volume_wait_must_remain_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = "quick_settings_effect_deadline=$((SECONDS + 30))"
            self.assertIn(marker, text)
            script.write_text(
                text.replace(
                    marker, "quick_settings_effect_deadline=$((SECONDS + 300))", 1
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SECONDS + 30", result.stderr)

    def test_evidence_package_set_must_include_pipewire_audio(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = '              "pipewire-audio",\n'
            self.assertIn(marker, text)
            evidence_start = text.index("required_packages = {")
            marker_index = text.index(marker, evidence_start)
            workflow.write_text(
                text[:marker_index] + text[marker_index + len(marker) :],
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "evidence package set must include pipewire-audio", result.stderr
            )

    def test_quick_settings_draft_binding_must_be_atomic_with_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            atomic = "if quick_settings_bind_draft; then"
            self.assertIn(atomic, text)
            script.write_text(
                text.replace(atomic, "if quick_settings_ready; then", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "must atomically acquire the Quick Settings draft",
                result.stderr,
            )

    def test_quick_settings_audit_baseline_must_precede_panel_open(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            audit = "audit_count_before=\"$(sqlite3 \"$audio_audit\" 'SELECT count(*) FROM transient_effect_audit;' 2>/dev/null || printf '0')\""
            opened = "checked_quick_settings_call linura.quick-settings-qualification openSettings >/dev/null"
            self.assertLess(text.index(audit), text.index(opened))
            text = text.replace(audit + "\n", "", 1)
            text = text.replace(opened + "\n", opened + "\n" + audit + "\n", 1)
            script.write_text(text, encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "must capture the transient-audit baseline before opening Quick Settings",
                result.stderr,
            )

    def test_restart_recovery_must_use_a_defined_single_call_readiness_predicate(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            definition = "quick_settings_recovered() {"
            wait = 'wait_until "Quick Settings recovery after linurad restart" quick_settings_recovered'
            self.assertIn(definition, text)
            self.assertIn(wait, text)
            script.write_text(
                text.replace(definition, "quick_settings_recovery_removed() {", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("quick_settings_recovered", result.stderr)

    def test_lifecycle_feedback_runtime_cases_cannot_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            contract = root / "contracts/v010-shell-runtime-qualification.toml"
            text = contract.read_text(encoding="utf-8").replace(
                '  "lifecycle-feedback-verified-success",\n',
                "",
                1,
            )
            contract.write_text(text, encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("required_cases drifted", result.stderr)

    def test_ui_qualification_fixtures_must_be_isolated_before_next_surface(
        self,
    ) -> None:
        transitions = (
            (
                'pass_case "workstation-panel-entrypoints"',
                "systemctl --user stop linura-panel-qualification.service",
            ),
            (
                'pass_case "palette-session-generation-isolation"',
                "systemctl --user stop linura-palette-qualification.service",
            ),
        )
        for passed_case, stop in transitions:
            with self.subTest(stop=stop), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
                text = script.read_text(encoding="utf-8")
                transition = passed_case + "\n\n" + stop + "\n"
                self.assertIn(transition, text)
                script.write_text(
                    text.replace(transition, passed_case + "\n", 1),
                    encoding="utf-8",
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "must stop completed UI qualification fixtures before starting the next surface",
                    result.stderr,
                )

    def test_substrate_must_include_workstation_recording_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            substrate = root / "contracts/v010-shell-runtime-substrate.toml"
            text = substrate.read_text(encoding="utf-8")
            marker = '  "wf-recorder",\n'
            self.assertIn(marker, text)
            substrate.write_text(text.replace(marker, "", 1), encoding="utf-8")
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("runtime_packages drifted", result.stderr)

    def test_vm_launcher_must_retain_interactive_display_modes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
            text = launcher.read_text(encoding="utf-8")
            marker = "interactive:vnc)"
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "interactive:removed)", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("interactive:vnc)", result.stderr)

    def test_automated_runtime_must_finalize_visual_recording(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = '"$workstation_recorder" stop "$workstation_recording"'
            self.assertGreaterEqual(text.count(marker), 2)
            script.write_text(
                text.replace(marker, 'echo "recording not finalized"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "shell runtime recorder must finalize on both success and cleanup paths",
                result.stderr,
            )

    def test_workflow_must_host_verify_automated_recording(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "Verify automated workstation recording"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, "Skip automated workstation recording", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(marker, result.stderr)

    def test_evidence_package_set_must_include_recorder(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/v010-shell-runtime-qualification.yml"
            text = workflow.read_text(encoding="utf-8")
            evidence_start = text.index("required_packages = {")
            marker = '              "wf-recorder",\n'
            marker_index = text.index(marker, evidence_start)
            workflow.write_text(
                text[:marker_index] + text[marker_index + len(marker) :],
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "evidence package set must include wf-recorder", result.stderr
            )

    def test_acceptance_contract_cannot_allow_virtual_level_c(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            contract = root / "contracts/v010-workstation-acceptance.toml"
            text = contract.read_text(encoding="utf-8")
            marker = "virtualization_allowed = false"
            self.assertIn(marker, text)
            contract.write_text(
                text.replace(marker, "virtualization_allowed = true", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("level_c.virtualization_allowed", result.stderr)

    def test_interactive_launcher_must_self_build_exact_source_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = (
                root / "qualification/v010/workstation-acceptance/launch-interactive.sh"
            )
            text = launcher.read_text(encoding="utf-8")
            marker = 'cargo +"$RUST_VERSION" build --workspace --release --locked --target "$release_target"'
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, 'echo "exact-source build omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "interactive workstation launcher missing exact-source invariant",
                result.stderr,
            )

    def test_interactive_launcher_rejects_caller_supplied_authority_binary_contract(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = (
                root / "qualification/v010/workstation-acceptance/launch-interactive.sh"
            )
            text = launcher.read_text(encoding="utf-8")
            marker = '        --source-root) source_root="$2"; shift 2 ;;\n'
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(
                    marker,
                    '        --linurad) linurad_binary="$2"; shift 2 ;;\n' + marker,
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "must not accept a caller-supplied authority binary", result.stderr
            )

    def test_automated_recorder_requires_success_and_cleanup_finalization(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
            text = script.read_text(encoding="utf-8")
            marker = '"$workstation_recorder" stop "$workstation_recording"'
            self.assertGreaterEqual(text.count(marker), 2)
            script.write_text(
                text.replace(marker, 'echo "cleanup finalization omitted"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("finalize on both success and cleanup paths", result.stderr)

    def test_recorder_must_reject_early_exit_before_requested_stop(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            recorder = (
                root / "qualification/v010/workstation-acceptance/record-session.sh"
            )
            text = recorder.read_text(encoding="utf-8")
            marker = "workstation recorder exited before requested stop"
            self.assertIn(marker, text)
            recorder.write_text(
                text.replace(marker, "workstation recorder already stopped", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bounded recording contract", result.stderr)

    def test_hardware_capture_signal_path_must_terminate(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = capture.read_text(encoding="utf-8")
            marker = "trap 'exit 0' INT TERM"
            self.assertIn(marker, text)
            capture.write_text(
                text.replace(marker, "trap cleanup INT TERM", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("maintained-hardware invariant", result.stderr)

    def test_hardware_capture_evidence_names_remain_fixture_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = capture.read_text(encoding="utf-8")
            marker = 'evidence_basename="hardware-$fixture_id"'
            self.assertIn(marker, text)
            capture.write_text(
                text.replace(marker, 'evidence_basename="workstation-hardware"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("maintained-hardware invariant", result.stderr)

    def test_interactive_launcher_accepts_git_worktree_shape_and_rejects_untracked_drift(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = (
                root / "qualification/v010/workstation-acceptance/launch-interactive.sh"
            )
            text = launcher.read_text(encoding="utf-8")
            self.assertIn("rev-parse --is-inside-work-tree", text)
            self.assertNotIn('-d "$source_root/.git"', text)
            self.assertIn("status --porcelain=v1 --untracked-files=all", text)

            launcher.write_text(
                text.replace(
                    "status --porcelain=v1 --untracked-files=all",
                    "diff --quiet",
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("status --porcelain=v1 --untracked-files=all", result.stderr)

    def test_interactive_recording_bundle_must_be_host_cross_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = (
                root / "qualification/v010/workstation-acceptance/launch-interactive.sh"
            )
            text = launcher.read_text(encoding="utf-8")
            marker = (
                "interactive recording guest metadata differs from host verification"
            )
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "metadata accepted without cross-check", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("interactive workstation launcher missing", result.stderr)

    def test_live_session_signal_path_finalizes_recording_and_exits(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            session = (
                root / "qualification/v010/workstation-acceptance/run-live-session.sh"
            )
            text = session.read_text(encoding="utf-8")
            marker = "trap 'exit 0' INT TERM"
            self.assertIn(marker, text)
            session.write_text(
                text.replace(marker, "trap cleanup INT TERM", 1), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "interactive live session missing recorder lifecycle invariant",
                result.stderr,
            )

    def test_vm_launcher_rejects_unbounded_resource_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
            text = launcher.read_text(encoding="utf-8")
            marker = "memory >= 1024 && memory <= 65536"
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "memory >= 0", 1), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bounded graphical VM contract", result.stderr)

    def test_live_session_must_fail_if_compositor_or_shell_dies(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            session = (
                root / "qualification/v010/workstation-acceptance/run-live-session.sh"
            )
            text = session.read_text(encoding="utf-8")
            marker = "Linura Shell exited during interactive acceptance"
            self.assertIn(marker, text)
            session.write_text(
                text.replace(marker, "shell exit ignored", 1), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "interactive live session missing recorder lifecycle invariant",
                result.stderr,
            )

    def test_interactive_host_verification_must_stream_digest_check(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = (
                root / "qualification/v010/workstation-acceptance/launch-interactive.sh"
            )
            text = launcher.read_text(encoding="utf-8")
            marker = "sha256sum --check --strict"
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "true # digest check removed", 1), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("interactive workstation launcher missing", result.stderr)

    def test_hardware_capture_must_detect_recorder_death_before_user_stop(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = capture.read_text(encoding="utf-8")
            marker = "Level C recorder exited before requested stop"
            self.assertIn(marker, text)
            capture.write_text(
                text.replace(marker, "recorder failure ignored", 1), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("maintained-hardware invariant", result.stderr)

    def test_interactive_authority_build_must_use_exact_git_archive_not_worktree(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = (
                root / "qualification/v010/workstation-acceptance/launch-interactive.sh"
            )
            text = launcher.read_text(encoding="utf-8")
            marker = 'tar -xzf "$source_archive" -C "$build_root"'
            self.assertIn(marker, text)
            self.assertIn('cd "$build_root"', text)
            self.assertIn(
                'linurad_binary="$build_root/target/$release_target/release/linurad"',
                text,
            )
            launcher.write_text(
                text.replace(marker, 'cp -a "$source_root/." "$build_root/"', 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "interactive workstation launcher missing exact-source invariant",
                result.stderr,
            )

    def test_live_session_must_fail_if_linurad_dies(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            session = (
                root / "qualification/v010/workstation-acceptance/run-live-session.sh"
            )
            text = session.read_text(encoding="utf-8")
            marker = "linurad exited during interactive acceptance"
            self.assertIn(marker, text)
            session.write_text(
                text.replace(marker, "linurad exit ignored", 1), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "interactive live session missing recorder lifecycle invariant",
                result.stderr,
            )

    def test_level_c_runner_cannot_gain_generic_command_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            runner = (
                root
                / "qualification/v010/workstation-acceptance/run-hardware-qualification.sh"
            )
            text = runner.read_text(encoding="utf-8")
            runner.write_text(
                text + '\n# forbidden regression\neval "$@"\n',
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "Level C hardware runner contains forbidden generic command surface",
                result.stderr,
            )

    def test_level_c_capture_revalidates_source_before_recorder_start(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = capture.read_text(encoding="utf-8")
            marker = 'source_checkout_matches || fail "Level C source checkout changed before recorder start"'
            self.assertIn(marker, text)
            capture.write_text(
                text.replace(marker, "true # source revalidation removed", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "Level C hardware capture missing physical/fail-closed boundary",
                result.stderr,
            )

    def test_level_c_capture_revalidates_source_during_finalization_and_publication(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = capture.read_text(encoding="utf-8")
            marker = (
                'if [[ "$evidence_valid" -eq 1 ]] && ! source_checkout_matches; then'
            )
            self.assertEqual(text.count(marker), 2)
            self.assertGreaterEqual(text.count("source_checkout_matches"), 9)
            capture.write_text(
                text.replace(marker, 'if [[ "$evidence_valid" -eq 1 ]]; then'),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exact-source finalization invariant", result.stderr)

    def test_level_b_must_verify_private_substrate_copy_before_resize(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = (
                root / "qualification/v010/workstation-acceptance/launch-interactive.sh"
            )
            content = launcher.read_text(encoding="utf-8")
            marker = '[[ "$copied_sha" == "$prepared_sha" ]] || fail'
            self.assertIn(marker, content)
            launcher.write_text(
                content.replace(marker, "true # private copy verification removed", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("private substrate copy", result.stderr)

    def test_level_c_must_lock_fixture_before_removing_recording(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            content = capture.read_text(encoding="utf-8")
            marker = 'python3 -u "$source_root/tools/workstation_capture_lock.py" "$capture_lock"'
            self.assertIn(marker, content)
            capture.write_text(
                content.replace(marker, "true # fixture lock removed", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("lock the fixture", result.stderr)

    def test_level_c_non_recorded_capture_refuses_stale_recording_first(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = capture.read_text(encoding="utf-8")
            marker = "stale_recordings=()"
            self.assertIn(marker, text)
            capture.write_text(
                text.replace(marker, "true # stale cleanup removed", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("refuse stale recording evidence", result.stderr)

    def test_level_c_lock_helper_must_keep_no_follow_and_single_link_guards(
        self,
    ) -> None:
        for marker in (
            "os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC",
            "lock.st_nlink != 1",
            "stat.S_IMODE(lock.st_mode) != 0o600",
            "fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)",
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                helper = root / "tools/workstation_capture_lock.py"
                text = helper.read_text(encoding="utf-8")
                self.assertIn(marker, text)
                helper.write_text(
                    text.replace(marker, "False # safety invariant removed", 1),
                    encoding="utf-8",
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "capture lock helper missing safety boundary", result.stderr
                )

    def test_level_c_stale_evidence_refusal_must_cover_other_fixtures(self) -> None:
        for marker in (
            '"$evidence_root"/hardware-*.mkv',
            '"$evidence_root"/hardware-*.metadata.json',
            '"$evidence_root"/hardware-*.sha256',
            'stale_recordings+=("$stale_recording")',
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                capture = (
                    root
                    / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
                )
                text = capture.read_text(encoding="utf-8")
                self.assertIn(marker, text)
                capture.write_text(
                    text.replace(marker, "true # cross-fixture cleanup removed", 1),
                    encoding="utf-8",
                )
                result = self._run(root)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    "preflight and refuse every retained fixture", result.stderr
                )

    def test_level_c_snapshot_symlink_guard_cannot_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = capture.read_text(encoding="utf-8")
            marker = '[[ ! -L "$destination" ]]'
            self.assertIn(marker, text)
            capture.write_text(
                text.replace(marker, "true # snapshot symlink guard removed", 1),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("safely publishing a new snapshot", result.stderr)

    def test_level_c_snapshot_atomic_publication_cannot_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            capture = (
                root
                / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
            )
            text = capture.read_text(encoding="utf-8")
            marker = 'mv -fT -- "$snapshot_temporary_dir/$snapshot_name" "$evidence_root/$snapshot_name"'
            self.assertIn(marker, text)
            capture.write_text(
                text.replace(
                    marker,
                    'cp "$snapshot_temporary_dir/$snapshot_name" "$evidence_root/$snapshot_name"',
                    1,
                ),
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("safely publishing a new snapshot", result.stderr)

    def test_level_c_runner_requires_complete_bounded_orchestration_surface(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            runner = (
                root
                / "qualification/v010/workstation-acceptance/run-hardware-qualification.sh"
            )
            text = runner.read_text(encoding="utf-8")
            marker = "finalize-run)"
            self.assertIn(marker, text)
            runner.write_text(
                text.replace(marker, "finalize-disabled)"), encoding="utf-8"
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("bounded case protocol", result.stderr)

    def test_level_c_orchestrator_cannot_gain_generic_subprocess_shell(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            orchestrator = root / "tools/workstation_q11_runner.py"
            text = orchestrator.read_text(encoding="utf-8")
            orchestrator.write_text(
                text + '\n# forbidden regression\nsubprocess.run("id", shell=True)\n',
                encoding="utf-8",
            )
            result = self._run(root)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("forbidden generic execution surface", result.stderr)


if __name__ == "__main__":
    unittest.main()
