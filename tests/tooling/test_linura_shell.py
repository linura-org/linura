from __future__ import annotations

from pathlib import Path
import re
import shutil
import tempfile
import unittest

from tools import check_linura_shell

ROOT = Path(__file__).resolve().parents[2]


class LinuraShellContractTests(unittest.TestCase):
    def test_control1_freshness_wire_value_matches_audio_client(self) -> None:
        observation = (ROOT / "crates/linura-observation/src/lib.rs").read_text(
            encoding="utf-8"
        )
        transport = (ROOT / "crates/linura-dbus/src/lib.rs").read_text(encoding="utf-8")
        client = (
            ROOT / "apps/linura-shell/bridge/audio_session_controller.cpp"
        ).read_text(encoding="utf-8")
        self.assertIn('Self::Current => "current"', observation)
        self.assertIn("response.freshness.as_str().into()", transport)
        self.assertIn('if (freshness != QStringLiteral("current"))', client)
        self.assertIn('freshness_ = QStringLiteral("fresh")', client)

    def _copy_fixture(self, destination: Path) -> None:
        for relative in check_linura_shell.REQUIRED:
            source = ROOT / relative
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

    def test_pinned_qt_dependencies_are_required_in_exact_acquisition_step(self):
        for package in (
            "qt6-base-dev",
            "qt6-declarative-dev",
            "qml6-module-qtquick-controls=6.4.2+dfsg-4build3",
            "qml6-module-qtquick-layouts=6.4.2+dfsg-4build3",
        ):
            with self.subTest(package=package), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                self._copy_fixture(root)
                workflow = root / ".github/workflows/ci.yml"
                content = workflow.read_text(encoding="utf-8")
                line = f"            {package}\n"
                self.assertIn(line, content)
                workflow.write_text(content.replace(line, "", 1), encoding="utf-8")
                self.assertIn(
                    f"Linura Shell CI pinned APT prerequisite missing: {package}",
                    check_linura_shell.validate(root),
                )

    def test_other_native_ctest_cannot_mask_shell(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/ci.yml"
            source = workflow.read_text(encoding="utf-8")
            boundary = "      - name: Build and install Linura Shell QML modules\n"
            self.assertEqual(source.count(boundary), 1)
            source = source.replace(
                boundary, "      - name: Unexpected renamed shell build\n", 1
            )
            # Keep the other native CTest unchanged; a global text search
            # would incorrectly accept it as the shell's qualification.
            self.assertIn('ctest --test-dir "$build_dir" --output-on-failure', source)
            workflow.write_text(source, encoding="utf-8")
            failures = check_linura_shell.validate(root)
            missing = (
                "Linura Shell CI contract missing: "
                'ctest --test-dir "$build_dir" --output-on-failure'
            )
            self.assertIn(missing, failures)

    def test_native_session_client_tests_must_execute_in_canonical_ci(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/ci.yml"
            source = workflow.read_text(encoding="utf-8")
            command = 'ctest --test-dir "$build_dir" --output-on-failure'
            self.assertIn(command, source)
            workflow.write_text(source.replace(command, "true", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertIn(f"Linura Shell CI contract missing: {command}", failures)

        for name in (
            "session-client-receipt",
            "session-client-tracking",
            "session-client-surface",
        ):
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as temp_dir:
                    root = Path(temp_dir)
                    self._copy_fixture(root)
                    cmake = root / "apps/linura-shell/bridge/CMakeLists.txt"
                    source = cmake.read_text(encoding="utf-8")
                    marker = f"add_test(NAME {name} "
                    self.assertIn(marker, source)
                    cmake.write_text(
                        source.replace(marker, "add_test(NAME removed ", 1),
                        encoding="utf-8",
                    )
                    failures = check_linura_shell.validate(root)
                    self.assertTrue(
                        any(
                            "Linura Shell bridge CMake contract missing:" in failure
                            and marker in failure
                            for failure in failures
                        ),
                        failures,
                    )

    def test_repository_shell_contract_is_valid(self) -> None:
        self.assertEqual(check_linura_shell.validate(ROOT), [])

    def test_shell_state_directory_contract_rejects_widening(self) -> None:
        unit = "packaging/systemd/user/linura-shell.service"
        for original, replacement in (
            ("StateDirectory=linura-shell", ""),
            ("StateDirectoryMode=0700", "StateDirectoryMode=0755"),
            ("ProtectSystem=strict", "ProtectSystem=full"),
            ("StateDirectory=linura-shell", "StateDirectory=other"),
            (
                "StateDirectory=linura-shell",
                "StateDirectory=linura-shell\nReadWritePaths=/home",
            ),
        ):
            with self.subTest(original=original, replacement=replacement):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self._copy_fixture(root)
                    service = root / unit
                    contents = service.read_text(encoding="utf-8")
                    self.assertIn(original, contents)
                    service.write_text(
                        contents.replace(original, replacement, 1),
                        encoding="utf-8",
                    )
                    self.assertTrue(
                        any(
                            "Linura Shell service" in failure
                            for failure in check_linura_shell.validate(root)
                        )
                    )

    def test_packaged_session_and_power_dependencies_are_complete(self) -> None:
        assets = check_linura_shell.REQUIRED_IMAGE_ASSETS
        for plugin, qml in (
            ("session", "SessionControls.qml"),
            ("power", "PowerControls.qml"),
        ):
            for name in (qml, "manifest.json"):
                path = f"apps/linura-shell/plugins/{plugin}/{name}"
                self.assertEqual(
                    assets[path],
                    f"usr/share/linura/shell/plugins/{plugin}/{name}",
                )
                self.assertIn(path, check_linura_shell.REQUIRED)

        for plugin, name in (
            ("session", "SessionControls.qml"),
            ("session", "manifest.json"),
            ("power", "PowerControls.qml"),
            ("power", "manifest.json"),
        ):
            with self.subTest(plugin=plugin, name=name):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self._copy_fixture(root)
                    image = root / "tools/image.py"
                    source = image.read_text(encoding="utf-8")
                    entry = (
                        f'    ROOT\n    / "apps/linura-shell/plugins/{plugin}/{name}": '
                        f'"usr/share/linura/shell/plugins/{plugin}/{name}",\n'
                    )
                    self.assertIn(entry, source)
                    image.write_text(source.replace(entry, "", 1), encoding="utf-8")
                    self.assertIn(
                        "Arch image shell integration missing: ROOT / "
                        f"'apps/linura-shell/plugins/{plugin}/{name}' -> "
                        f"'usr/share/linura/shell/plugins/{plugin}/{name}'",
                        check_linura_shell.validate(root),
                    )

    def test_session_power_protocol_manifest_tracks_exact_client_surface(self) -> None:
        for plugin, required in (
            (
                "session",
                "org.linura.Authority1.GetProtectiveLockSettingRequestStatus",
            ),
            ("session", "org.linura.Authority1.GetOwnDisplaySnapshot"),
            ("session", "org.linura.Authority1.GetDisplayLayoutStatus"),
            (
                "session",
                "org.linura.Authority1.GetOwnNativeIdleStatus",
            ),
            (
                "session",
                "org.linura.Authority1.GetOwnIdleAdvisoryPreference",
            ),
            (
                "session",
                "org.linura.Authority1.SetOwnIdleAdvisoryPreference",
            ),
            (
                "power",
                "org.linura.Authority1.GetOwnSessionTransition",
            ),
        ):
            with self.subTest(plugin=plugin):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self._copy_fixture(root)
                    path = root / f"apps/linura-shell/plugins/{plugin}/manifest.json"
                    source = path.read_text(encoding="utf-8")
                    self.assertIn(required, source)
                    path.write_text(
                        source.replace(required, "org.linura.Authority1.Invalid", 1),
                        encoding="utf-8",
                    )
                    self.assertIn(
                        f"Linura {plugin} plugin manifest must remain exact, "
                        "first-party and authority-free",
                        check_linura_shell.validate(root),
                    )

    def test_device_surfaces_cannot_drop_ownership_or_turn_preview_into_dispatch(self):
        for relative, original, replacement in (
            (
                "plugins/control-center/ControlCenterPanel.qml",
                "controller: root.sessionController",
                "controller: unrelated",
            ),
            (
                "plugins/session/DisplayControls.qml",
                "root.controller.refreshDisplays()",
                "root.controller.request(1)",
            ),
            (
                "bridge/session_controller.cpp",
                "GetOwnDisplaySnapshot",
                "BeginDisplayLayout",
            ),
            (
                "bridge/session_controller.cpp",
                "GetDisplayLayoutStatus",
                "ConfirmDisplayLayout",
            ),
            (
                "bridge/session_controller.cpp",
                "generation != displayGeneration_",
                "false",
            ),
            (
                "bridge/display_report.cpp",
                "now - report.observed >= report.validFor",
                "false",
            ),
            (
                "plugins/power/PowerControls.qml",
                "!enabled || !transition.reviewing",
                "false",
            ),
        ):
            with (
                self.subTest(original=original),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                self._copy_fixture(root)
                path = root / "apps/linura-shell" / relative
                source = path.read_text(encoding="utf-8")
                self.assertIn(original, source)
                path.write_text(source.replace(original, replacement), encoding="utf-8")
                self.assertTrue(check_linura_shell.validate(root))

    def test_session_power_manifest_and_import_boundaries_fail_closed(self) -> None:
        for plugin in ("session", "power"):
            with self.subTest(plugin=plugin):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self._copy_fixture(root)
                    path = root / f"apps/linura-shell/plugins/{plugin}/manifest.json"
                    source = path.read_text(encoding="utf-8")
                    self.assertIn('"authority": "none"', source)
                    path.write_text(
                        source.replace(
                            '"authority": "none"',
                            '"authority": "root", "capabilities": ["system.admin"]',
                        ),
                        encoding="utf-8",
                    )
                    self.assertIn(
                        f"Linura {plugin} plugin manifest must remain exact, "
                        "first-party and authority-free",
                        check_linura_shell.validate(root),
                    )
        for relative, marker in (
            (
                "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml",
                'import "../session" as Session',
            ),
            (
                "apps/linura-shell/plugins/session/SessionControls.qml",
                'import "../power" as Power',
            ),
        ):
            with self.subTest(relative=relative):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    self._copy_fixture(root)
                    path = root / relative
                    source = path.read_text(encoding="utf-8")
                    self.assertIn(marker, source)
                    path.write_text(source.replace(marker, "", 1), encoding="utf-8")
                    self.assertIn(
                        f"packaged session/power QML relative import missing: {marker}",
                        check_linura_shell.validate(root),
                    )

    def test_session_client_components_are_mandatory_with_real_qml_dependencies(
        self,
    ) -> None:
        for original in (
            'ctest --test-dir "$build_dir" --output-on-failure',
            "qml6-module-qtquick-controls=6.4.2+dfsg-4build3",
            "qml6-module-qtquick-layouts=6.4.2+dfsg-4build3",
        ):
            with (
                self.subTest(original=original),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                self._copy_fixture(root)
                workflow = root / ".github/workflows/ci.yml"
                source = workflow.read_text(encoding="utf-8")
                self.assertIn(original, source)
                workflow.write_text(
                    source.replace(original, "removed-s17-component-check", 1),
                    encoding="utf-8",
                )
                expected = (
                    f"Linura Shell CI pinned APT prerequisite missing: {original}"
                    if original.startswith("qml6-module-")
                    else f"Linura Shell CI contract missing: {original}"
                )
                self.assertIn(expected, check_linura_shell.validate(root))

    def test_image_doctor_cannot_omit_the_security_owner_native_modules(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._copy_fixture(root)
            image = root / "tools/image.py"
            source = image.read_text(encoding="utf-8")
            original = "dict.fromkeys(SHELL_BRIDGE_QT_MODULES + UI_SDK_QT_MODULES + SECURITY_OWNER_MODULES)"
            self.assertIn(original, source)
            image.write_text(
                source.replace(
                    original,
                    "dict.fromkeys(SHELL_BRIDGE_QT_MODULES + UI_SDK_QT_MODULES)",
                    1,
                ),
                encoding="utf-8",
            )
            self.assertIn(
                f"Arch image shell integration missing: {original}",
                check_linura_shell.validate(root),
            )

    def test_s17_recovery_reload_and_receipts_cannot_gain_effect_authority(
        self,
    ) -> None:
        for relative, original, weakened, expected in (
            (
                "bridge/session_controller.cpp",
                "void SessionController::refreshNativeSleepStatus()\n{",
                "void SessionController::refreshNativeSleepStatus()\n{\n    convergeTransition(Reboot);",
                "S17 sleep diagnostics must never initiate or acknowledge effects",
            ),
            (
                "bridge/session_controller.cpp",
                "if (nativeSleepQueryPending_ || nativeIdleQueryPending_ || "
                "idlePreferenceQueryPending_ ||",
                "if (false || nativeIdleQueryPending_ || "
                "idlePreferenceQueryPending_ ||",
                "S17 sleep diagnostics safety contract missing: "
                "if (nativeSleepQueryPending_ || nativeIdleQueryPending_ || "
                "idlePreferenceQueryPending_ ||",
            ),
            (
                "bridge/session_controller.cpp",
                "timer->setInterval(5000)",
                "timer->setInterval(1)",
                "S17 sleep diagnostics must retain the bounded polling interval",
            ),
            (
                "bridge/session_controller.cpp",
                "void SessionController::loadTracking()\n{",
                "void SessionController::loadTracking()\n{\n    convergeTransition(Reboot);",
                "S17 shell reload must never resume or replay effects",
            ),
            (
                "bridge/session_controller.cpp",
                "void SessionController::recover()\n{",
                "void SessionController::recover()\n{\n    convergeLock(Lock);",
                "S17 shell recovery must never resume or replay effects",
            ),
            (
                "bridge/session_controller.cpp",
                "void SessionController::recover()\n{",
                'void SessionController::recover()\n{\n    call(QStringLiteral("ConfigureProtectiveLock"), {}, [](const QDBusMessage &) {});',
                "S17 shell recovery must never resume or replay effects",
            ),
            (
                "bridge/session_controller.cpp",
                "if (!retain(operation, ProtectiveSettingRequest, resource, enabled))",
                "if (false)",
                "S17 consent must retain exact request material before its write",
            ),
            (
                "bridge/session_controller.cpp",
                "if (!retain(operation, TransitionRequest))",
                "if (false)",
                "S17 shell client safety contract missing: if (!retain(operation, TransitionRequest))",
            ),
            (
                "bridge/session_receipt.cpp",
                'r.verification == QStringLiteral("satisfied")',
                "true",
                'S17 shell completion contract missing: r.verification == QStringLiteral("satisfied")',
            ),
            (
                "bridge/session_receipt.cpp",
                "r.stages == stages",
                "true",
                "S17 shell completion contract missing: r.stages == stages",
            ),
        ):
            with (
                self.subTest(original=original),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                self._copy_fixture(root)
                path = root / "apps/linura-shell" / relative
                source = path.read_text(encoding="utf-8")
                self.assertIn(original, source)
                path.write_text(source.replace(original, weakened, 1), encoding="utf-8")
                self.assertIn(expected, check_linura_shell.validate(root))

    def test_s17_receipt_guard_is_format_invariant_but_cannot_be_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._copy_fixture(root)
            path = root / "apps/linura-shell/bridge/session_controller.cpp"
            source = path.read_text(encoding="utf-8")
            source, count = re.subn(
                r"validSessionReceipt\(receipt, requestId\(\), expectedResource,\s*kind_ == TransitionRequest\)",
                "validSessionReceipt(receipt, requestId(), expectedResource,\n    kind_ == TransitionRequest)",
                source,
            )
            self.assertEqual(count, 1)
            path.write_text(source, encoding="utf-8")
            self.assertEqual(check_linura_shell.validate(root), [])
            path.write_text(
                source.replace("validSessionReceipt", "removedReceiptCheck", 1),
                encoding="utf-8",
            )
            self.assertIn(
                "S17 shell client safety contract missing: "
                "validSessionReceipt(receipt, requestId(), expectedResource, kind_ == TransitionRequest)",
                check_linura_shell.validate(root),
            )

    def test_workspace_focus_waits_for_native_popup_activation(self) -> None:
        relative = "apps/linura-shell/panel/WorkstationPanel.qml"
        for original, weakened in (
            ("return item.Window.active", "return true"),
            (
                "return item.activeFocus && item.Window.active",
                "return item.activeFocus",
            ),
        ):
            with (
                self.subTest(original=original),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                self._copy_fixture(root)
                panel = root / relative
                source = panel.read_text(encoding="utf-8")
                self.assertIn(original, source)
                panel.write_text(
                    source.replace(original, weakened, 1), encoding="utf-8"
                )
                self.assertIn(
                    f"Workstation panel contract missing: {original}",
                    check_linura_shell.validate(root),
                )

    def test_escape_shortcuts_cannot_move_to_quickshell_window_proxies(self) -> None:
        import re

        for relative, activation in (
            (
                "apps/linura-shell/panel/WorkstationPanel.qml",
                "panel.releaseKeyboardEntry()",
            ),
        ):
            with (
                self.subTest(activation=activation),
                tempfile.TemporaryDirectory() as directory,
            ):
                root = Path(directory)
                self._copy_fixture(root)
                path = root / relative
                text = path.read_text(encoding="utf-8")
                match = re.search(
                    r'Shortcut \{\s*sequence: "Escape"\s*context: Qt.WindowShortcut\s*enabled: [^\n]+\s*onActivated: '
                    + re.escape(activation)
                    + r"\s*\}",
                    text,
                )
                self.assertIsNotNone(match)
                assert match is not None
                shortcut = match.group()
                text = text[: match.start()] + text[match.end() :]
                marker = (
                    "PopupWindow {"
                    if activation != "panel.releaseKeyboardEntry()"
                    else "PanelWindow {"
                )
                self.assertIn(marker, text)
                path.write_text(
                    text.replace(marker, marker + "\n" + shortcut, 1), encoding="utf-8"
                )
                self.assertIn(
                    "Workstation Escape shortcut must bind to its native window content item",
                    check_linura_shell.validate(root),
                )

    def test_popup_escape_requires_native_focused_control_handler(self) -> None:
        for relative in (
            "apps/linura-shell/tray/SystemTrayView.qml",
            "apps/linura-shell/panel/WorkstationPanel.qml",
        ):
            for marker in (
                "Keys.onEscapePressed: event =>",
                "event.accepted = event.key === Qt.Key_Escape",
            ):
                with (
                    self.subTest(relative=relative, marker=marker),
                    tempfile.TemporaryDirectory() as directory,
                ):
                    root = Path(directory)
                    self._copy_fixture(root)
                    path = root / relative
                    text = path.read_text()
                    self.assertIn(marker, text)
                    path.write_text(text.replace(marker, "escape-handler-omitted", 1))
                    self.assertIn(
                        "Popup Escape must be handled once by its focused native action row",
                        check_linura_shell.validate(root),
                    )

    def test_expired_pre_dispatch_observation_retries_without_ever_dispatching(
        self,
    ) -> None:
        client = (
            ROOT / "apps/linura-shell/bridge/audio_session_controller.cpp"
        ).read_text(encoding="utf-8")
        header = (
            ROOT / "apps/linura-shell/bridge/audio_session_controller.h"
        ).read_text(encoding="utf-8")
        self.assertIn("constexpr int kPreApplyExpiredObservationRetries = 3;", client)
        self.assertIn("int expiredObservationRetries = 0;", header)
        self.assertIn("&& !pending_->dispatched", client)
        self.assertIn("++pending_->expiredObservationRetries;", client)
        self.assertIn("observe(ObservePurpose::PreApply);", client)
        self.assertLess(
            client.index("++pending_->expiredObservationRetries;"),
            client.index("void AudioSessionController::dispatchEffect()"),
        )
        self.assertIn("samePrecondition(pending_->displayed, snapshot)", client)

    def test_expired_pre_dispatch_retry_is_part_of_checked_shell_contract(self) -> None:
        # Count every retry, bound the count, and forbid post-dispatch replay.
        for marker, replacement in (
            ("++pending_->expiredObservationRetries;", "/* retry removed */"),
            (
                "pending_->expiredObservationRetries\n"
                "                        < kPreApplyExpiredObservationRetries",
                "true /* retry ceiling removed */",
            ),
            (
                "&& !pending_->dispatched\n"
                "                    && pending_->expiredObservationRetries",
                "&& true /* post-dispatch guard removed */\n"
                "                    && pending_->expiredObservationRetries",
            ),
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                client = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
                before = client.read_text(encoding="utf-8")
                self.assertIn(marker, before)
                client.write_text(
                    before.replace(marker, replacement, 1), encoding="utf-8"
                )
                failures = check_linura_shell.validate(root)
                self.assertTrue(
                    any(
                        "Linura Shell bridge authority contract missing:" in message
                        for message in failures
                    ),
                    failures,
                )

    def test_workstation_global_shortcuts_must_remain_bound_in_shipped_profile(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            profile = (
                root
                / "packaging/arch/archiso/airootfs/etc/skel/.config/hypr/hyprland.lua"
            )
            text = profile.read_text(encoding="utf-8")
            marker = 'hl.dsp.global("linura:workstationPanel")'
            self.assertEqual(text.count(marker), 1)
            profile.write_text(
                text.replace(marker, 'hl.dsp.global("linura:otherTarget")', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("Hyprland profile shortcut contract" in item for item in failures)
            )

    def test_workstation_shortcut_profile_cannot_gain_process_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            profile = (
                root
                / "packaging/arch/archiso/airootfs/etc/skel/.config/hypr/hyprland.lua"
            )
            profile.write_text(
                profile.read_text(encoding="utf-8")
                + '\nhl.bind("SUPER + CTRL + X", hl.dsp.exec_cmd("sh -c id"))\n',
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must not introduce process/code execution" in item
                    for item in failures
                )
            )

    def test_qml_cannot_gain_process_or_provider_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml"
            )
            panel.write_text(
                panel.read_text(encoding="utf-8")
                + '\n// Process { command: ["wpctl"] }\n',
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "forbidden authority/process/provider surface" in item
                    for item in failures
                )
            )

    def test_manifest_cannot_become_capability_grant(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            manifest = root / "apps/linura-shell/plugins/control-center/manifest.json"
            text = manifest.read_text(encoding="utf-8")
            manifest.write_text(
                text.replace(
                    '"authority": "none",',
                    '"authority": "none",\n  "capabilities": ["system.audio.control"],',
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Control Center shell manifest must not become a capability grant",
                failures,
            )

    def test_standalone_control_center_must_remain_roadmap_scaffold(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            contract = root / "contracts/components.toml"
            text = contract.read_text(encoding="utf-8")
            start = text.index('id = "linura-control-center"')
            end = text.find("[[component]]", start)
            if end == -1:
                end = len(text)
            block = text[start:end]
            changed = block.replace(
                'maturity = "roadmap-scaffold"',
                'maturity = "integrated-experimental"',
                1,
            )
            contract.write_text(text[:start] + changed + text[end:], encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "standalone linura-control-center maturity" in item
                    for item in failures
                )
            )

    def test_pre_dispatch_state_binding_cannot_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = "samePrecondition(pending_->displayed, snapshot)"
            self.assertEqual(text.count(marker), 1)
            source.write_text(text.replace(marker, "true", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("pre-dispatch state check" in item for item in failures)
            )

    def test_post_receipt_reobservation_cannot_be_removed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = "observe(ObservePurpose::PostApply)"
            self.assertEqual(text.count(marker), 1)
            source.write_text(
                text.replace(marker, "pending_.reset()", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("re-observe after receipt" in item for item in failures)
            )

    def test_shell_bridge_transport_must_remain_timeout_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = "session.setTimeout(kEffectTimeoutMs)"
            self.assertEqual(text.count(marker), 1)
            source.write_text(text.replace(marker, "", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "authority contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_control_center_must_have_a_packaged_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "apps/linura-shell/org.linura.ControlCenter.desktop"
            text = launcher.read_text(encoding="utf-8")
            marker = (
                "Exec=/usr/bin/qs -p /usr/share/linura/shell "
                "ipc call -- linura.shell toggleControlCenter"
            )
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "Exec=/bin/false", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("packaged launcher contract missing" in item for item in failures)
            )

    def test_audio_observation_must_be_inactive_without_audio_surface(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            self.assertNotIn("refreshTimer_", text)
            source.write_text(
                text + "\n// refreshTimer_ regression\n", encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must not poll while audio controls are inactive" in item
                    for item in failures
                )
            )

    def test_shell_root_must_own_shared_audio_controller_activity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "active: shell.controlCenterOpen || shell.quickSettingsOpen"
            self.assertEqual(text.count(marker), 1)
            shell.write_text(
                text.replace(marker, "active: shell.controlCenterOpen", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "exclusively own shared audio-controller activation" in item
                    for item in failures
                )
            )

    def test_audio_panels_cannot_own_shared_controller_activity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml"
            )
            panel.write_text(
                panel.read_text(encoding="utf-8")
                + "\n// forbidden lifecycle ownership\nConnections { target: controller; Component.onCompleted: controller.setActive(opened) }\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must not own shared audio-controller activation" in item
                    for item in failures
                )
            )

    def test_workstation_panel_must_cover_all_live_screens(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "model: Quickshell.screens"
            self.assertIn(marker, text)
            panel.write_text(text.replace(marker, "model: []", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_overlay_requests_must_carry_originating_screen(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "root.quickSettingsRequested(panel.screen)"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "root.quickSettingsRequested()", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_generic_shell_entrypoints_must_resolve_focused_monitor(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "Hyprland.monitorFor(screen) === focusedMonitor"
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(marker, "false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell root contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_shell_overlays_must_bind_to_selected_screen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "targetScreen: shell.overlayScreen ? shell.overlayScreen : shell.defaultOverlayScreen()"
            self.assertEqual(text.count(marker), 3)
            shell.write_text(
                text.replace(marker, "targetScreen: null", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Linura Shell must bind Control Center, Quick Settings and Command Palette to one selected overlay screen",
                failures,
            )

    def test_lifecycle_feedback_must_pin_initiating_screen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = (
                "targetScreen: shell.lifecycleFeedbackScreen\n"
                "            ? shell.lifecycleFeedbackScreen\n"
                "            : shell.defaultOverlayScreen()"
            )
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(
                    marker,
                    "targetScreen: shell.overlayScreen ? shell.overlayScreen : shell.defaultOverlayScreen()",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Lifecycle feedback must remain pinned to its initiating screen",
                failures,
            )

    def test_lifecycle_feedback_screen_capture_must_be_generation_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "shell.lifecycleFeedbackGeneration = presentationGeneration"
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(marker, "shell.lifecycleFeedbackGeneration = 0", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell root contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_overlay_navigation_must_preserve_selected_screen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "onControlCenterRequested: shell.showControlCenterOnScreen(shell.overlayScreen)"
            self.assertEqual(text.count(marker), 2)
            shell.write_text(
                text.replace(
                    marker, "onControlCenterRequested: shell.showControlCenter()", 1
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Linura Shell overlay-to-Control-Center navigation must preserve the selected screen",
                failures,
            )

    def test_workstation_panel_must_expose_live_delegate_instances(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = (
                "readonly property int instantiatedPanelCount: panels.instances.length"
            )
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(
                    marker,
                    "readonly property int instantiatedPanelCount: screenCount",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_has_keyboard_only_entry_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "onPressed: workstationPanel.focusPanelOnScreen(shell.defaultOverlayScreen())"
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(marker, "onPressed: shell.toggleQuickSettings()", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell root contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_cross_screen_focus_releases_non_target_panels(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "instance.releaseKeyboardEntry()"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "instance.focusKeyboardEntry()", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_keyboard_focus_state_machine_is_dynamic(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "WlrLayershell.keyboardFocus: panel.keyboardReleasePending"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(
                    marker,
                    "WlrLayershell.keyboardFocus: WlrKeyboardFocus.OnDemand",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_keyboard_entry_focuses_real_control(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "WlrKeyboardFocus.Exclusive"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "return true", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_keyboard_entry_releases_on_escape(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "onActivated: panel.releaseKeyboardEntry()"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "onActivated: {}", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_handoffs_release_keyboard_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = (
                "panel.releaseKeyboardEntry()\n"
                "                            root.commandPaletteRequested(panel.screen)"
            )
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(
                    marker,
                    "root.commandPaletteRequested(panel.screen)",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    item.startswith(
                        "Workstation panel actions must release keyboard-entry ownership before handoff"
                    )
                    for item in failures
                )
            )

    def test_workstation_panel_qualification_must_activate_real_controls(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "control.click()"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "root.quickSettingsRequested(panel.screen)", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_workspace_growth_is_bounded_with_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            inline_marker = "visible: panel.workspaceIsInline(index)"
            overflow_marker = "visible: !panel.workspaceIsInline(index)"
            self.assertIn(inline_marker, text)
            self.assertIn(overflow_marker, text)
            panel.write_text(
                text.replace(inline_marker, "visible: true", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item
                    and inline_marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_must_not_mirror_side_group_growth(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            forbidden = "Layout.preferredWidth: Math.max(leftGroup.implicitWidth, rightGroup.implicitWidth)"
            self.assertNotIn(forbidden, text)
            panel.write_text(
                text.replace(
                    "spacing: theme.spacingXs",
                    "spacing: theme.spacingXs\n                    " + forbidden,
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Workstation panel side groups must not mirror unbounded implicit widths",
                failures,
            )

    def test_workstation_workspace_overflow_uses_screen_adjusted_popup_window(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "anchor.adjustment: PopupAdjustment.All"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "anchor.adjustment: PopupAdjustment.None", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workspace_overflow_preserves_native_popup_focus_grab(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "grabFocus: true"
            self.assertIn(marker, text)
            self.assertNotIn("HyprlandFocusGrab {", text)
            panel.write_text(
                text.replace(marker, "grabFocus: false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in issue and marker in issue
                    for issue in failures
                )
            )

    def test_workspace_overflow_escape_restores_focus_to_opener(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = (
                "panel.restoreKeyboardEntry(\n"
                "                        workspaceOverflowButton,\n"
                "                        Qt.TabFocusReason\n"
                "                    )"
            )
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Workstation workspace overflow cancellation must restore compositor keyboard mode and focus through the opener-or-fallback path",
                failures,
            )

    def test_workspace_overflow_model_closure_restores_keyboard_session(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = (
                "onWorkspaceOverflowCountChanged: {\n"
                "                if (workspaceOverflowCount === 0 && workspaceOverflowWindow.visible)\n"
                "                    panel.dismissWorkspaceOverflow()\n"
                "            }"
            )
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(
                    marker,
                    "onWorkspaceOverflowCountChanged: {\n"
                    "                if (workspaceOverflowCount === 0)\n"
                    "                    workspaceOverflowWindow.visible = false\n"
                    "            }",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Workstation workspace overflow model-driven closure must restore the keyboard session",
                failures,
            )

    def test_workstation_keyboard_restore_falls_back_when_opener_disappears(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = (
                "function keyboardRestoreTarget(control) {\n"
                "                if (controlIsUsable(control))\n"
                "                    return control\n"
                "                if (controlIsUsable(commandPaletteButton))\n"
                "                    return commandPaletteButton\n"
                "                return null\n"
                "            }"
            )
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(
                    marker,
                    "function keyboardRestoreTarget(control) {\n"
                    "                return control\n"
                    "            }",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Workstation panel keyboard restoration must fall back to a stable visible control when an opener disappears",
                failures,
            )

    def test_workspace_overflow_scrolls_focused_row_into_view(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "workspaceOverflowFlickable.ensureVisible(workspaceOverflowEntry)"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Workstation workspace overflow must scroll the focused action into view",
                failures,
            )

    def test_workstation_panel_must_reserve_exact_top_zone(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "exclusiveZone: root.panelHeight"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "exclusiveZone: 0", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_panel_cannot_gain_process_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            panel.write_text(
                panel.read_text(encoding="utf-8")
                + '\nimport Quickshell.Io\nProcess { command: ["sh"] }\n',
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "workstation panel contains forbidden process/authority surface"
                    in item
                    for item in failures
                )
            )

    def test_system_tray_inline_growth_is_bounded_with_overflow(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "visible: index < root.effectiveInlineItemLimit"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(marker, "visible: true", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray inline presentation must remain bounded by inlineItemLimit",
                failures,
            )

    def test_system_tray_overflow_retains_items_outside_inline_budget(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "visible: index >= root.effectiveInlineItemLimit"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(marker, "visible: false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray overflow must retain every item excluded from the inline budget",
                failures,
            )

    def test_system_tray_overflow_uses_screen_adjusted_popup_window(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "anchor.adjustment: PopupAdjustment.All"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(marker, "anchor.adjustment: PopupAdjustment.None", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_system_tray_overflow_preserves_native_popup_focus_grab(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "grabFocus: true"
            self.assertIn(marker, text)
            self.assertNotIn("HyprlandFocusGrab {", text)
            tray.write_text(
                text.replace(marker, "grabFocus: false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in issue and marker in issue
                    for issue in failures
                )
            )

    def test_system_tray_focus_acquisition_follows_native_popup_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "Qt.callLater(root.focusFirstOverflowEntry)"
            self.assertIn(
                "if (!overflowWindow.visible || !overflowWindow.backingWindowVisible",
                text,
            )
            self.assertIn(
                "&& entry.visible && entry.enabled && entry.activeFocus", text
            )
            self.assertEqual(text.count(marker), 2)
            tray.write_text(
                text.replace(marker, "Qt.callLater(function() {})"), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_workstation_tray_readiness_is_exported_across_component_boundaries(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "function trayOverflowReadinessState(index, itemIndex)"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(
                    marker, "function deletedReadinessMethod(index, itemIndex)", 1
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in issue and marker in issue
                    for issue in failures
                )
            )

    def test_tray_popup_must_preserve_parent_seat_focus_until_native_grab(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            start = text.index("function releaseKeyboardEntryForPopup()")
            end = text.index("function keyboardEntryFocused()", start)
            block = text[start:end]
            self.assertNotIn("panel.keyboardNavigationActive =", block)
            self.assertIn("panel.keyboardReleasePending = false", block)
            panel.write_text(
                text[:start]
                + block.replace(
                    "panel.keyboardReleasePending = false",
                    "panel.keyboardReleasePending = true",
                    1,
                )
                + text[end:],
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("native popup handoff must preserve" in issue for issue in failures)
            )

    def test_popup_handoff_cannot_change_parent_keyboard_mode(self) -> None:
        for navigation_active in ("true", "false"):
            with (
                self.subTest(navigation_active=navigation_active),
                tempfile.TemporaryDirectory() as temp_dir,
            ):
                root = Path(temp_dir)
                self._copy_fixture(root)
                panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
                text = panel.read_text(encoding="utf-8")
                marker = "function releaseKeyboardEntryForPopup() {"
                panel.write_text(
                    text.replace(
                        marker,
                        marker
                        + "\n                panel.keyboardNavigationActive = "
                        + navigation_active,
                        1,
                    ),
                    encoding="utf-8",
                )
                failures = check_linura_shell.validate(root)
                self.assertTrue(
                    any(
                        "native popup handoff must preserve" in issue
                        for issue in failures
                    )
                )

    def test_panel_keyboard_entry_requires_native_window_activation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "&& commandPaletteButton.Window.active"
            self.assertIn(marker, text)
            panel.write_text(text.replace(marker, "", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in issue
                    and "commandPaletteButton.Window.active" in issue
                    for issue in failures
                )
            )

    def test_tray_readiness_requires_native_window_activation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "&& entry.Window.active\n            && entry.width > 0 && entry.height > 0"
            self.assertIn(marker, text)
            tray.write_text(text.replace(marker, "", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in issue and marker in issue
                    for issue in failures
                )
            )

    def test_tray_cancellation_preserves_mode_until_native_focus_returns(self) -> None:
        markers = (
            "root.overflowKeyboardReturnPending = returnKeyboardFocus === true",
            "if (!root.overflowKeyboardReturnPending)\n                    root.interactionStarted()",
            "function restoreKeyboardAfterNativeUnmap()",
            "if (root.overflowKeyboardReturnPending\n                && !overflowWindow.visible\n                && !overflowWindow.backingWindowVisible)",
            "Qt.callLater(root.restoreKeyboardAfterNativeUnmap)",
            "return overflowButton.activeFocus && overflowButton.Window.active",
            "if (hostWindow === overflowWindow)\n            root.popupInteractionStarted()",
        )
        for marker in markers:
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                self._copy_fixture(root)
                tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
                text = tray.read_text(encoding="utf-8")
                self.assertIn(marker, text)
                tray.write_text(text.replace(marker, "", 1), encoding="utf-8")
                failures = check_linura_shell.validate(root)
                self.assertTrue(
                    any(
                        "System tray contract missing" in issue and marker in issue
                        for issue in failures
                    )
                )

    def test_workspace_popup_external_dismissal_exits_no_keyboard_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            content = panel.read_text(encoding="utf-8")
            marker = "workspaceFocusRetry.stop()\n                        panel.releaseKeyboardEntry()"
            self.assertIn(marker, content)
            panel.write_text(
                content.replace(marker, "workspaceOverflowWindow.visible = false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "workspace popup must release temporary" in issue
                    for issue in failures
                )
            )

    def test_workspace_popup_focus_waits_for_native_popup_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "Qt.callLater(panel.focusFirstWorkspaceOverflowEntry)"
            self.assertEqual(text.count(marker), 2)
            panel.write_text(
                text.replace(marker, "Qt.callLater(function() {})"), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel contract missing" in issue
                    or "workspace focus must follow" in issue
                    for issue in failures
                )
            )

    def test_native_popup_focus_acquisition_remains_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            for path in (
                "apps/linura-shell/tray/SystemTrayView.qml",
                "apps/linura-shell/panel/WorkstationPanel.qml",
            ):
                source = root / path
                content = source.read_text(encoding="utf-8")
                marker = "++attempts >= 20"
                self.assertIn(marker, content)
                source.write_text(content.replace(marker, "false", 1), encoding="utf-8")
                failures = check_linura_shell.validate(root)
                self.assertTrue(
                    any(marker in issue for issue in failures),
                    msg=f"unbounded popup focus acquisition was not rejected: {path}",
                )
                source.write_text(content, encoding="utf-8")

    def test_system_tray_overflow_cannot_regress_to_item_popup(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            self.assertNotIn("LinuraPopover {", text)
            tray.write_text(
                text + "\nLinuraPopover {}\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray overflow must not use an item popup constrained by panel geometry",
                failures,
            )

    def test_system_tray_native_menu_maps_anchor_through_host_content_item(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = (
                "hostWindow.contentItem.mapFromItem(anchorItem, 0, anchorItem.height)"
            )
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(
                    marker,
                    "hostWindow.mapFromItem(anchorItem, 0, anchorItem.height)",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_system_tray_native_menu_uses_its_actual_host_window(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "root.openMenu(modelData, overflowEntry, overflowWindow)"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(
                    marker,
                    "root.openMenu(modelData, overflowEntry, root.panelWindow)",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_system_tray_overflow_escape_restores_focus_to_opener(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "root.keyboardReturnRequested(overflowButton)"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(marker, "", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray overflow cancellation must request compositor keyboard-mode restoration for its opener",
                failures,
            )

    def test_system_tray_model_driven_overflow_closure_restores_keyboard_session(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = (
                "onOverflowCountChanged: {\n"
                "        if (overflowCount === 0 && overflowWindow.visible)\n"
                "            root.dismissOverflow(true)\n"
                "    }"
            )
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(
                    marker,
                    "onOverflowCountChanged: {\n"
                    "        if (overflowCount === 0)\n"
                    "            overflowWindow.visible = false\n"
                    "    }",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray model-driven overflow closure must restore the panel keyboard session",
                failures,
            )

    def test_system_tray_overflow_scrolls_focused_row_into_view(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "overflowFlickable.ensureVisible(overflowEntry)"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(marker, "", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray overflow must scroll the focused action into view",
                failures,
            )

    def test_system_tray_native_menu_keeps_overflow_host_mapped(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "root.openMenu(modelData, overflowEntry, overflowWindow)"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(
                    marker,
                    marker
                    + "\n                                overflowWindow.visible = false",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray overflow must keep its mapped host alive while a native menu is open",
                failures,
            )

    def test_system_tray_only_menu_activation_does_not_dismiss_host(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = (
                "if (item.onlyMenu) {\n"
                "            root.openMenu(item, anchorItem, hostWindow)\n"
                "            return false"
            )
            self.assertIn(marker, text)
            tray.write_text(
                text.replace("            return false", "            return true", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray overflow menu-lifetime contract missing" in item
                    for item in failures
                )
            )

    def test_system_tray_accessibility_press_invokes_primary_action(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "Accessible.onPressAction: entry.primaryAction()"
            self.assertIn(marker, text)
            tray.write_text(text.replace(marker, "", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_system_tray_supports_keypad_enter(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "Keys.onEnterPressed: event =>"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(marker, "Keys.onEscapePressed: event =>", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_system_tray_secondary_action_has_keyboard_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = (
                "Keys.onReturnPressed: event => {\n"
                "                if ((event.modifiers & Qt.ShiftModifier) !== 0)\n"
                "                    entry.secondaryAction()"
            )
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(
                    marker,
                    "Keys.onReturnPressed: event => {\n"
                    "                if (false)\n"
                    "                    entry.secondaryAction()",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray secondary action must be keyboard-accessible from both Return and keypad Enter",
                failures,
            )

    def test_system_tray_native_menu_has_keyboard_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "event.key === Qt.Key_Menu"
            self.assertEqual(text.count(marker), 2)
            tray.write_text(
                text.replace(marker, "false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray inline and overflow native menus must both remain keyboard-accessible",
                failures,
            )

    def test_system_tray_metadata_must_render_as_plain_text(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            text_component = root / "apps/linura-shell/ui/LinuraText.qml"
            text = text_component.read_text(encoding="utf-8")
            marker = "textFormat: Text.PlainText"
            self.assertIn(marker, text)
            text_component.write_text(
                text.replace(marker, "textFormat: Text.AutoText", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "LinuraText must render protocol and first-party strings as plain text by default",
                failures,
            )

    def test_system_tray_tooltip_metadata_must_render_as_plain_text(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "textFormat: Text.PlainText"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(marker, "textFormat: Text.AutoText", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "System tray tooltip metadata must render through an explicit plain-text boundary",
                failures,
            )

    def test_tray_popup_focus_return_must_reenter_panel_keyboard_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "panel.restoreKeyboardEntry(control, Qt.TabFocusReason)"
            self.assertEqual(text.count(marker), 1)
            panel.write_text(
                text.replace(
                    marker,
                    "control.forceActiveFocus(Qt.TabFocusReason)",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                f"Workstation panel contract missing: {marker}",
                failures,
            )

    def test_system_tray_metadata_must_remain_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "clean.length <= 128"
            self.assertIn(marker, text)
            tray.write_text(text.replace(marker, "true", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_status_clock_must_not_spawn_a_process(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            status = root / "apps/linura-shell/status/WorkstationStatus.qml"
            text = status.read_text(encoding="utf-8")
            marker = "property int clockPrecision: SystemClock.Minutes"
            self.assertEqual(text.count(marker), 1)
            status.write_text(
                text.replace(marker, 'Process { command: ["date"] }', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "workstation status contains forbidden process/authority surface"
                    in item
                    for item in failures
                )
            )

    def test_top_overlays_must_stay_below_workstation_panel(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            quick = (
                root / "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml"
            )
            text = quick.read_text(encoding="utf-8")
            marker = "top: root.topInset + theme.spacingLg"
            self.assertIn(marker, text)
            quick.write_text(
                text.replace(marker, "top: theme.spacingLg", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Quick Settings must render below the workstation panel", failures
            )

    def test_lifecycle_feedback_cannot_gain_process_or_provider_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            surface = (
                root
                / "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml"
            )
            surface.write_text(
                surface.read_text(encoding="utf-8")
                + '\nimport Quickshell.Io\nProcess { command: ["wpctl"] }\n',
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Lifecycle feedback presentation contains forbidden" in item
                    or "trusted shell QML contains forbidden" in item
                    for item in failures
                )
            )

    def test_lifecycle_feedback_must_be_click_through(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            surface = (
                root
                / "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml"
            )
            text = surface.read_text(encoding="utf-8")
            self.assertIn("mask: Region {}", text)
            surface.write_text(
                text.replace("    mask: Region {}\n", "", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Lifecycle feedback shell contract missing: mask: Region {}" in item
                    for item in failures
                )
            )

    def test_lifecycle_feedback_must_expose_single_alert_accessibility_node(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            surface = (
                root
                / "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml"
            )
            text = surface.read_text(encoding="utf-8")
            marker = "Accessible.role: Accessible.AlertMessage"
            self.assertIn(marker, text)
            surface.write_text(
                text.replace(marker, "Accessible.role: Accessible.StaticText", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "live alert accessibility role" in item
                    or "Lifecycle feedback shell contract missing: Accessible.role: Accessible.AlertMessage"
                    in item
                    for item in failures
                )
            )

    def test_lifecycle_feedback_must_preserve_exact_phase_outcome_ordering(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            surface = (
                root
                / "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml"
            )
            text = surface.read_text(encoding="utf-8")
            marker = 'return nextOutcome === "target-changed"'
            self.assertIn(marker, text)
            surface.write_text(
                text.replace(
                    marker,
                    'return nextOutcome === "target-changed" || nextOutcome === "precondition-changed"',
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Lifecycle feedback transition state-machine contract drifted",
                failures,
            )

    def test_lifecycle_feedback_new_generation_requires_finished_predecessor(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            surface = (
                root
                / "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml"
            )
            text = surface.read_text(encoding="utf-8")
            marker = "!finalOutcome"
            self.assertIn(marker, text)
            surface.write_text(
                text.replace(marker, "false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Lifecycle feedback shell contract missing: !finalOutcome" in item
                    for item in failures
                )
            )

    def test_lifecycle_feedback_must_stay_clear_of_top_right_settings_panels(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            surface = (
                root
                / "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml"
            )
            text = surface.read_text(encoding="utf-8")
            self.assertIn("anchors { bottom: true; right: true }", text)
            surface.write_text(
                text.replace(
                    "anchors { bottom: true; right: true }",
                    "anchors { top: true; right: true }",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("must not compete with top-right" in item for item in failures)
            )

    def test_lifecycle_feedback_manifest_cannot_gain_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            manifest = (
                root / "apps/linura-shell/plugins/notifications-osd/manifest.json"
            )
            text = manifest.read_text(encoding="utf-8").replace(
                '"authority": "none",',
                '"authority": "none",\n  "capabilities": ["system.audio.control"],',
                1,
            )
            manifest.write_text(text, encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("Lifecycle feedback manifest" in item for item in failures)
            )

    def test_verified_lifecycle_feedback_must_follow_post_effect_verification(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = "observe(ObservePurpose::PostApply);"
            injected = (
                "publishLifecycleFeedback(\n"
                "                1,\n"
                "                FeedbackPhase::Verified,\n"
                "                FeedbackOutcome::Changed,\n"
                "                50,\n"
                "                true);\n"
            )
            source.write_text(
                text.replace(marker, injected + "            " + marker, 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "exactly one verified final lifecycle presentation path" in item
                    for item in failures
                )
            )

    def test_lifecycle_feedback_must_not_clip_amplified_authoritative_volume(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = "presentationVolumePercent(snapshot.volumePercent)"
            self.assertEqual(text.count(marker), 3)
            source.write_text(
                text.replace(marker, "std::min(snapshot.volumePercent, 100)", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must never clip authoritative amplified volume" in item
                    for item in failures
                )
            )

    def test_lifecycle_feedback_signal_cannot_expose_free_form_copy(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            header = root / "apps/linura-shell/bridge/audio_session_controller.h"
            text = header.read_text(encoding="utf-8")
            marker = "        const QString &outcome,\n"
            self.assertIn(marker, text)
            header.write_text(
                text.replace(marker, marker + "        const QString &title,\n", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must not expose authority/evidence identifiers or free-form presentation copy"
                    in item
                    for item in failures
                )
            )

    def test_missing_control_service_must_be_unavailable_not_stale(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = "isServiceUnavailableError(reply.errorName())"
            self.assertEqual(text.count(marker), 2)
            source.write_text(text.replace(marker, "false", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "classify Control1 and Session1 service disappearance" in item
                    for item in failures
                )
            )

    def test_ipc_open_must_request_initial_keyboard_focus(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml"
            )
            text = panel.read_text(encoding="utf-8")
            marker = "closeButton.forceActiveFocus(Qt.TabFocusReason)"
            self.assertEqual(text.count(marker), 1)
            panel.write_text(
                text.replace(marker, "controller.refresh()", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Control Center shell panel contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_keyboard_changes_must_preserve_slider_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml"
            )
            text = panel.read_text(encoding="utf-8")
            self.assertNotIn("volumeSlider.value =", text)
            panel.write_text(
                text.replace(
                    "root.draftVolume = Math.max(0, root.draftVolume - 1)",
                    "root.draftVolume = Math.max(0, root.draftVolume - 1)\n"
                    "                            volumeSlider.value = root.draftVolume",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("preserve the slider value binding" in item for item in failures)
            )

    def test_closed_initial_observation_must_reset_to_inactive(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = 'QStringLiteral("Audio controls are inactive.")'
            self.assertIn(marker, text)
            source.write_text(
                text.replace(marker, 'QStringLiteral("still loading")', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "reset canceled audio observations to inactive" in item
                    for item in failures
                )
            )

    def test_closing_panel_must_cancel_undispatched_effect(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = "pending_.has_value() && !pending_->dispatched"
            self.assertIn(marker, text)
            source.write_text(text.replace(marker, "false", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "authority contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_active_observation_failure_must_recover_with_bounded_retry(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = "retryTimer_.start(delay)"
            self.assertIn(marker, text)
            source.write_text(text.replace(marker, "return", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("bounded observation recovery" in item for item in failures)
            )

    def test_no_reply_must_be_classified_as_service_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            marker = 'QStringLiteral("org.freedesktop.DBus.Error.NoReply")'
            self.assertEqual(text.count(marker), 1)
            source.write_text(
                text.replace(marker, 'QStringLiteral("org.example.Missing")', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(any("NoReply" in item for item in failures))

    def test_control_center_must_consume_linura_ui_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml"
            )
            text = panel.read_text(encoding="utf-8")
            self.assertIn("LinuraButton {", text)
            panel.write_text(
                text.replace("LinuraButton {", "Button {", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("consume Linura UI primitives" in item for item in failures)
            )

    def test_ui_sdk_focus_contract_cannot_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            button = root / "apps/linura-shell/ui/LinuraButton.qml"
            text = button.read_text(encoding="utf-8")
            marker = "theme.focusBorderWidth"
            self.assertIn(marker, text)
            button.write_text(
                text.replace(marker, "theme.borderWidth", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(any("Linura UI SDK component" in item for item in failures))

    def test_image_asset_validation_is_format_invariant(self) -> None:
        import ast

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._copy_fixture(root)
            image = root / "tools/image.py"
            image.write_text(
                ast.unparse(ast.parse(image.read_text(encoding="utf-8"))) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(check_linura_shell.validate(root), [])

    def test_image_asset_remap_is_not_satisfied_by_comment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._copy_fixture(root)
            image = root / "tools/image.py"
            content = image.read_text(encoding="utf-8")
            old_target = "usr/share/linura/shell/plugins/control-center/manifest.json"
            self.assertIn(old_target, content)
            image.write_text(
                content.replace(
                    f'": "{old_target}",',
                    '": "usr/share/linura/shell/incorrect.json",',
                    1,
                )
                + f"\n# the old string {old_target} is not a runtime asset\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Arch image shell integration missing" in failure
                    and old_target in failure
                    for failure in failures
                ),
                failures,
            )

    def test_image_asset_must_use_literal_root_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._copy_fixture(root)
            image = root / "tools/image.py"
            content = image.read_text(encoding="utf-8")
            source = 'ROOT / "apps/linura-shell/shell.qml"'
            self.assertIn(source, content)
            image.write_text(
                content.replace(source, 'Path("apps/linura-shell/shell.qml")', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Arch image shell integration invalid RUNTIME_ASSETS mapping"
                    in failure
                    for failure in failures
                ),
                failures,
            )

    def test_ui_sdk_runtime_module_is_staged(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            image = root / "tools/image.py"
            text = image.read_text(encoding="utf-8")
            marker = "build_ui_sdk(paths.staged, paths.ui)"
            self.assertIn(marker, text)
            image.write_text(
                text.replace(marker, "missing_ui_sdk(paths.staged, paths.ui)", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("Arch image shell integration missing" in item for item in failures)
            )

    def test_shared_theme_token_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            theme = root / "apps/linura-shell/ui/LinuraTheme.qml"
            text = theme.read_text(encoding="utf-8")
            theme.write_text(
                text.replace(
                    "readonly property int spacingLg: 16",
                    "readonly property int spacingLg: 17",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(any("spacing.lg" in item for item in failures))

    def test_shell_package_and_service_staging_are_required(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            image = root / "tools/image.py"
            text = image.read_text(encoding="utf-8")
            marker = "graphical-session.target.wants/linura-shell.service"
            self.assertIn(marker, text)
            image.write_text(
                text.replace(marker, "missing-shell.service", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("Arch image shell integration missing" in item for item in failures)
            )

    def test_canonical_ci_must_compile_and_install_bridge(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/ci.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "cmake -S apps/linura-shell/bridge"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, "cmake -S unrelated", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("Linura Shell CI contract missing" in item for item in failures)
            )

    def test_canonical_ci_must_compile_and_install_ui_sdk(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/ci.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = "cmake -S apps/linura-shell/ui"
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, "cmake -S unrelated-ui", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("Linura Shell CI contract missing" in item for item in failures)
            )

    def test_shell_service_is_bound_to_graphical_session_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            service = root / "packaging/systemd/user/linura-shell.service"
            text = service.read_text(encoding="utf-8")
            marker = "BindsTo=graphical-session.target"
            self.assertIn(marker, text)
            service.write_text(text.replace(marker, "", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell user-service contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_workstation_qualification_requires_graphical_session_activation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            qualification = root / "docs/qualification/v0.10.0.md"
            text = qualification.read_text(encoding="utf-8")
            marker = "hyprland-session.target"
            self.assertIn(marker, text)
            qualification.write_text(
                text.replace(marker, "missing-session-target", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "v0.10 workstation session qualification missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_ui_sdk_module_is_required_for_product_imports(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml"
            )
            text = panel.read_text(encoding="utf-8")
            marker = "import org.linura.UI 1.0"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, 'import "../../ui"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Control Center shell panel contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_ui_sdk_rejects_authority_surface_in_new_component(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            component = root / "apps/linura-shell/ui/LinuraActionRow.qml"
            component.write_text(
                component.read_text(encoding="utf-8") + "\nProcess { }\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "forbidden authority/process/provider surface" in item
                    for item in failures
                )
            )

    def test_ui_sdk_cmake_module_contract_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            cmake = root / "apps/linura-shell/ui/CMakeLists.txt"
            text = cmake.read_text(encoding="utf-8")
            marker = "URI org.linura.UI"
            self.assertIn(marker, text)
            cmake.write_text(
                text.replace(marker, "URI org.linura.Broken", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura UI SDK CMake contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_icon_button_requires_explicit_accessible_name(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            component = root / "apps/linura-shell/ui/LinuraIconButton.qml"
            text = component.read_text(encoding="utf-8")
            marker = "required property string accessibleName"
            self.assertIn(marker, text)
            component.write_text(
                text.replace(marker, 'property string accessibleName: ""', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura UI SDK component" in item and marker in item
                    for item in failures
                )
            )

    def test_dialog_reopen_resets_decision_before_enter_transition(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            component = root / "apps/linura-shell/ui/LinuraDialog.qml"
            text = component.read_text(encoding="utf-8")
            marker = "onAboutToShow: decisionEmitted = false"
            self.assertIn(marker, text)
            component.write_text(
                text.replace(marker, "onOpened: decisionEmitted = false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura UI SDK component" in item and marker in item
                    for item in failures
                )
            )

    def test_dialog_nonaccepted_close_must_emit_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            component = root / "apps/linura-shell/ui/LinuraDialog.qml"
            text = component.read_text(encoding="utf-8")
            marker = "onClosed:"
            self.assertIn(marker, text)
            component.write_text(
                text.replace(marker, "onVisibleChanged:", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura UI SDK component" in item and marker in item
                    for item in failures
                )
            )

    def test_image_doctor_qt_probe_covers_ui_sdk_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            image = root / "tools/image.py"
            text = image.read_text(encoding="utf-8")
            marker = (
                'UI_SDK_QT_MODULES = ("Qt6Core", "Qt6Qml", '
                '"Qt6Quick", "Qt6QuickControls2")'
            )
            self.assertIn(marker, text)
            image.write_text(
                text.replace(
                    marker,
                    'UI_SDK_QT_MODULES = ("Qt6Core", "Qt6Qml")',
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Arch image shell integration missing" in item
                    and "Qt6QuickControls2" in item
                    for item in failures
                )
            )

    def test_command_palette_rejects_process_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            palette.write_text(
                palette.read_text(encoding="utf-8") + "\nProcess { }\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "forbidden authority/process/provider surface" in item
                    for item in failures
                )
            )

    def test_command_palette_manifest_cannot_gain_capabilities(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            manifest = root / "apps/linura-shell/plugins/command-palette/manifest.json"
            text = manifest.read_text(encoding="utf-8")
            manifest.write_text(
                text.replace(
                    '"authority": "none",',
                    '"authority": "none",\n  "capabilities": ["system.audio.control"],',
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("Command palette manifest" in item for item in failures)
            )

    def test_command_palette_must_use_linura_ui_primitives(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = "LinuraActionRow {"
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, "Button {", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette product surface must consume Linura UI primitives"
                    in item
                    or (
                        "Command palette shell contract missing" in item
                        and marker in item
                    )
                    for item in failures
                )
            )

    def test_application_controller_owns_visible_desktop_entry_model(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = "const applications = DesktopEntries.applications.values"
            self.assertEqual(text.count(marker), 2)
            controller.write_text(
                text.replace(marker, "const applications = []", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must read the visible desktop-entry model once for descriptors "
                    "and once immediately before launch" in item
                    for item in failures
                )
            )

    def test_application_controller_launches_only_exact_current_id(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = "if (application.id !== applicationId)"
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(marker, "if (false)", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Application launcher controller contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_application_controller_rejects_terminal_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = 'return "terminal-unsupported"'
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(marker, 'return "launched"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Application launcher controller contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_application_controller_rejects_generic_process_material(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            controller.write_text(
                controller.read_text(encoding="utf-8")
                + '\n// forbidden regression\nQuickshell.execDetached({ command: ["sh"] })\n',
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "forbidden authority/process/provider surface: execDetached" in item
                    or "must not bypass the fixed user-systemd broker" in item
                    for item in failures
                )
            )

    def test_application_catalog_filters_no_display_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            self.assertEqual(text.count("application.noDisplay"), 2)
            controller.write_text(
                text.replace("application.noDisplay", "false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must filter NoDisplay entries from discovery" in item
                    for item in failures
                )
            )

    def test_application_controller_preserves_forked_app_cgroup_lifetime(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = '"--property=ExitType=cgroup"'
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(marker, '"--property=ExitType=main"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must keep transient GUI applications alive until their cgroup is empty"
                    in item
                    for item in failures
                )
            )

    def test_application_controller_uses_user_systemd_app_slice(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            for marker in (
                '"/usr/bin/systemd-run"',
                '"--user"',
                '"--collect"',
                '"--service-type=exec"',
                '"--slice=app.slice"',
                '"--expand-environment=no"',
            ):
                self.assertIn(marker, text)

            marker = '"--slice=app.slice"'
            controller.write_text(
                text.replace(marker, '"--slice=linura-shell.slice"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Application launcher controller contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_application_controller_never_directly_executes_desktop_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            self.assertNotIn("application.execute()", text)
            controller.write_text(
                text + "\n// forbidden regression\napplication.execute()\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must not bypass the fixed user-systemd broker" in item
                    for item in failures
                )
            )

    def test_application_controller_passes_argv_directly_to_process_exec(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = "launchBroker.exec(command)"
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(marker, "launchBroker.exec({ command: command })", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must not bypass the fixed user-systemd broker" in item
                    or (
                        "Application launcher controller contract missing" in item
                        and marker in item
                    )
                    for item in failures
                )
            )

    def test_application_controller_has_single_bounded_broker_process(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            self.assertEqual(text.count("Process {"), 1)
            controller.write_text(
                text + "\nProcess { }\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must own exactly one bounded systemd-run broker process" in item
                    for item in failures
                )
            )

    def test_application_launch_waits_for_broker_result(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "onLaunchCompleted: (status, requestGeneration) =>"
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(marker, "onLaunchCompleted: status => {}", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell root contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_application_launch_completion_is_bound_to_palette_session(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = "if (!opened || requestGeneration !== sessionGeneration)"
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, "if (!opened)", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_application_launch_request_carries_palette_generation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = "applicationRequested(entry.applicationId, sessionGeneration)"
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, "applicationRequested(entry.applicationId, 0)", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_command_palette_cannot_gain_process_execution_surface(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            palette.write_text(
                palette.read_text(encoding="utf-8")
                + "\nimport Quickshell.Io\nProcess { }\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "command palette must not own process execution surface" in item
                    for item in failures
                )
            )

    def test_command_palette_cannot_retain_desktop_entry_provider_material(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            palette.write_text(
                palette.read_text(encoding="utf-8")
                + '\n// forbidden regression\nDesktopEntries.byId("org.example.App")\n',
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "presentation must not retain desktop-entry launch/provider material"
                    in item
                    for item in failures
                )
            )

    def test_shell_routes_application_id_through_launcher_controller(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "const status = applicationLauncher.launchApplication("
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(marker, 'const status = "invalid-target" // ', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell root contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_command_palette_manifest_declares_application_source(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            manifest = root / "apps/linura-shell/plugins/command-palette/manifest.json"
            text = manifest.read_text(encoding="utf-8")
            marker = '"xdg.desktop-entries"'
            self.assertIn(marker, text)
            manifest.write_text(
                text.replace(marker, '"arbitrary.processes"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette manifest must remain exact" in item
                    for item in failures
                )
            )

    def test_application_launcher_requires_systemd_255(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            profile = root / "profiles/arch-hyprland-v1.toml"
            text = profile.read_text(encoding="utf-8")
            marker = 'systemd = ">=255"'
            self.assertIn(marker, text)
            profile.write_text(
                text.replace(marker, 'systemd = ">=253"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("must require systemd >=255" in item for item in failures)
            )

    def test_workspace_navigation_requires_quickshell_031(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            profile = root / "profiles/arch-hyprland-v1.toml"
            text = profile.read_text(encoding="utf-8")
            marker = 'quickshell = ">=0.3.1"'
            self.assertIn(marker, text)
            profile.write_text(
                text.replace(marker, 'quickshell = ">=0.3.0"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("must require quickshell >=0.3.1" in item for item in failures)
            )

    def test_workspace_controller_owns_typed_hyprland_workspace_model(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = "const workspaces = Hyprland.workspaces.values"
            self.assertEqual(text.count(marker), 2)
            controller.write_text(
                text.replace(marker, "const workspaces = []", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "must read the live Hyprland workspace model once for descriptors "
                    "and once immediately before activation" in item
                    for item in failures
                )
            )

    def test_command_palette_cannot_retain_hyprland_provider_control(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            palette.write_text(
                palette.read_text(encoding="utf-8") + "\nimport Quickshell.Hyprland\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "presentation must not retain Hyprland provider control" in item
                    for item in failures
                )
            )

    def test_shell_routes_workspace_intent_through_controller(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "workspaceNavigation.activateWorkspace(workspaceId)"
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(marker, "false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell root contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_command_palette_workspace_target_uses_stable_numeric_identity(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = 'targetId: "navigation:workspace:" + workspace.id'
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(
                    marker,
                    'targetId: "navigation:workspace:" + workspace.name',
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_command_palette_does_not_break_current_index_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            self.assertNotIn("resultList.currentIndex =", text)

    def test_workspace_controller_uses_typed_activation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = "workspace.activate()"
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(marker, "return false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workspace navigation controller contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_workspace_controller_matches_exact_numeric_identity_before_activation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = "if (workspace.id !== workspaceId)"
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(marker, "if (false)", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workspace navigation controller contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_workspace_focus_uses_supported_workspace_property(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = "focused: workspace.focused"
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(marker, "focused: false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workspace navigation controller contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_workspace_controller_rejects_raw_hyprland_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml"
            )
            controller.write_text(
                controller.read_text(encoding="utf-8")
                + '\n// forbidden regression\nHyprland.dispatch("workspace 1")\n',
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "forbidden authority/process/provider surface: Hyprland.dispatch("
                    in item
                    for item in failures
                )
            )

    def test_command_palette_refreshes_when_workspace_descriptors_change(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = "onWorkspaceCatalogChanged:"
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, "onVisibleChanged:", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_command_palette_manifest_declares_workspace_navigation_source(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            manifest = root / "apps/linura-shell/plugins/command-palette/manifest.json"
            text = manifest.read_text(encoding="utf-8")
            marker = '"hyprland.workspaces"'
            self.assertIn(marker, text)
            manifest.write_text(
                text.replace(marker, '"arbitrary.commands"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette manifest must remain exact" in item
                    for item in failures
                )
            )

    def test_command_palette_keeps_keyboard_selection_visible(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = (
                "resultList.positionViewAtIndex(root.selectedIndex, ListView.Contain)"
            )
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, "// selection visibility removed", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_command_palette_list_current_index_tracks_selection(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = "currentIndex: root.selectedIndex"
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, "currentIndex: -1", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_command_palette_exposes_keyboard_selection_to_search_accessibility(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = "accessibleDescription: root.selectedAccessibilityDescription()"
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, 'accessibleDescription: ""', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_action_row_exposes_accessible_selected_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            component = root / "apps/linura-shell/ui/LinuraActionRow.qml"
            text = component.read_text(encoding="utf-8")
            marker = "Accessible.selected: control.selected"
            self.assertIn(marker, text)
            component.write_text(
                text.replace(marker, "Accessible.selected: false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura UI SDK component" in item and marker in item
                    for item in failures
                )
            )

    def test_text_field_preserves_accessible_description_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            component = root / "apps/linura-shell/ui/LinuraTextField.qml"
            text = component.read_text(encoding="utf-8")
            marker = (
                "Accessible.description: invalid ? errorText : accessibleDescription"
            )
            self.assertIn(marker, text)
            component.write_text(
                text.replace(
                    marker,
                    'Accessible.description: invalid ? errorText : ""',
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura UI SDK component" in item and marker in item
                    for item in failures
                )
            )

    def test_shell_root_owns_navigation_before_ipc_delegation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "function toggleCommandPalette()"
            ipc_index = text.index("IpcHandler {")
            root_method_index = text.index(marker)
            self.assertLess(root_method_index, ipc_index)

            text = (
                text[:root_method_index]
                + "function brokenToggleCommandPalette()"
                + text[root_method_index + len(marker) :]
            )
            shell.write_text(text, encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "root must own navigation method before IPC delegation" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_ipc_show_entrypoints_must_resolve_default_screen(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = "shell.showQuickSettingsOnScreen(shell.defaultOverlayScreen())"
            ipc_index = text.index("IpcHandler {")
            self.assertGreater(text.find(marker, ipc_index), ipc_index)
            shell.write_text(
                text[:ipc_index]
                + text[ipc_index:].replace(
                    marker,
                    "shell.showQuickSettings()",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Linura Shell IPC must delegate navigation method to ShellRoot: "
                + marker,
                failures,
            )

    def test_command_palette_global_shortcut_registration_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = 'name: "commandPalette"'
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(marker, 'name: "brokenCommandPalette"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell root contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_command_palette_must_have_a_packaged_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "apps/linura-shell/org.linura.CommandPalette.desktop"
            text = launcher.read_text(encoding="utf-8")
            marker = (
                "Exec=/usr/bin/qs -p /usr/share/linura/shell "
                "ipc call -- linura.shell toggleCommandPalette"
            )
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "Exec=/bin/false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette packaged launcher contract missing" in item
                    for item in failures
                )
            )

    def test_transient_shell_surfaces_remain_mutually_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            shell = root / "apps/linura-shell/shell.qml"
            text = shell.read_text(encoding="utf-8")
            marker = (
                "function showCommandPalette() {\n"
                "        shell.controlCenterOpen = false\n"
                "        shell.quickSettingsOpen = false\n"
                "        shell.commandPaletteOpen = true\n"
                "    }"
            )
            replacement = (
                "function showCommandPalette() {\n"
                "        shell.commandPaletteOpen = true\n"
                "    }"
            )
            self.assertIn(marker, text)
            shell.write_text(
                text.replace(marker, replacement, 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "transient surfaces must remain mutually exclusive" in item
                    for item in failures
                )
            )

    def test_quick_settings_open_focuses_always_enabled_close_control(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml"
            )
            text = panel.read_text(encoding="utf-8")
            marker = "closeButton.forceActiveFocus(Qt.TabFocusReason)"
            self.assertEqual(text.count(marker), 1)
            self.assertNotIn("volumeSlider.forceActiveFocus(Qt.TabFocusReason)", text)
            panel.write_text(
                text.replace(
                    marker, "volumeSlider.forceActiveFocus(Qt.TabFocusReason)", 1
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Quick Settings shell panel contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_quick_settings_manifest_cannot_gain_capability_grant(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            manifest = root / "apps/linura-shell/plugins/quick-settings/manifest.json"
            text = manifest.read_text(encoding="utf-8")
            marker = '"authority": "none",'
            self.assertIn(marker, text)
            manifest.write_text(
                text.replace(
                    marker,
                    marker + '\n  "capabilities": ["system.audio.control"],',
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(any("Quick Settings manifest" in item for item in failures))

    def test_quick_settings_cannot_gain_provider_or_process_authority(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml"
            )
            panel.write_text(
                panel.read_text(encoding="utf-8")
                + "\n// forbidden provider bypass: wpctl\n",
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "forbidden authority/process/provider surface" in item
                    for item in failures
                )
            )

    def test_quick_settings_manifest_must_bind_registered_volume_operation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            manifest = root / "apps/linura-shell/plugins/quick-settings/manifest.json"
            text = manifest.read_text(encoding="utf-8")
            marker = "operation:audio.output.set-session-volume"
            self.assertIn(marker, text)
            manifest.write_text(
                text.replace(marker, "operation:audio.output.unregistered-volume", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "bound to the registered session-volume operation" in item
                    for item in failures
                )
            )

    def test_quick_settings_must_have_a_packaged_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            launcher = root / "apps/linura-shell/org.linura.QuickSettings.desktop"
            text = launcher.read_text(encoding="utf-8")
            marker = (
                "Exec=/usr/bin/qs -p /usr/share/linura/shell "
                "ipc call -- linura.shell toggleQuickSettings"
            )
            self.assertIn(marker, text)
            launcher.write_text(
                text.replace(marker, "Exec=/bin/false", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Quick Settings packaged launcher contract missing" in item
                    for item in failures
                )
            )

    def test_command_palette_must_retain_quick_settings_navigation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = 'targetId: "navigation:quick-settings"'
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, 'targetId: "navigation:missing"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_application_launcher_must_reserve_quick_settings_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            controller = (
                root
                / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
            )
            text = controller.read_text(encoding="utf-8")
            marker = '"org.linura.QuickSettings.desktop"'
            self.assertIn(marker, text)
            controller.write_text(
                text.replace(marker, '"org.linura.QuickSettings.unreserved"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Application launcher controller contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_ui_sdk_control_size_token_drift_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            theme = root / "apps/linura-shell/ui/LinuraTheme.qml"
            text = theme.read_text(encoding="utf-8")
            marker = "readonly property int controlMd: 40"
            self.assertIn(marker, text)
            theme.write_text(
                text.replace(marker, "readonly property int controlMd: 41", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("design token control_size.md" in item for item in failures)
            )

    def test_shell_bridge_qml_plugin_must_keep_origin_rpath(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            cmake = root / "apps/linura-shell/bridge/CMakeLists.txt"
            text = cmake.read_text(encoding="utf-8")
            marker = 'INSTALL_RPATH "$ORIGIN"'
            self.assertIn(marker, text)
            cmake.write_text(
                text.replace(marker, 'INSTALL_RPATH ""', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell bridge CMake contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_shell_bridge_qml_install_must_include_backing_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            cmake = root / "apps/linura-shell/bridge/CMakeLists.txt"
            text = cmake.read_text(encoding="utf-8")
            marker = "TARGETS linura-shell-bridge linura-shell-bridgeplugin"
            self.assertIn(marker, text)
            cmake.write_text(
                text.replace(marker, "TARGETS linura-shell-bridgeplugin", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell bridge CMake contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_canonical_ci_must_verify_shell_bridge_dependency_closure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/ci.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = 'bridge_linkage="$(ldd "$bridge_plugin")"'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, 'bridge_linkage="unchecked"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell CI contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_ui_qml_plugin_must_keep_origin_rpath(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            cmake = root / "apps/linura-shell/ui/CMakeLists.txt"
            text = cmake.read_text(encoding="utf-8")
            marker = 'INSTALL_RPATH "$ORIGIN"'
            self.assertIn(marker, text)
            cmake.write_text(
                text.replace(marker, 'INSTALL_RPATH ""', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura UI SDK CMake contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_ui_qml_install_must_include_backing_library_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            cmake = root / "apps/linura-shell/ui/CMakeLists.txt"
            text = cmake.read_text(encoding="utf-8")
            marker = "TARGETS linura-ui linura-uiplugin"
            self.assertIn(marker, text)
            cmake.write_text(
                text.replace(marker, "TARGETS linura-uiplugin", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura UI SDK CMake contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_canonical_ci_must_verify_ui_plugin_dependency_closure(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            workflow = root / ".github/workflows/ci.yml"
            text = workflow.read_text(encoding="utf-8")
            marker = 'ui_linkage="$(ldd "$ui_plugin")"'
            self.assertIn(marker, text)
            workflow.write_text(
                text.replace(marker, 'ui_linkage="unchecked"', 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell CI contract missing" in item and marker in item
                    for item in failures
                )
            )

    def test_audio_bridge_dbus_demarshalling_must_use_read_side_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            bridge = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = bridge.read_text(encoding="utf-8")
            marker = (
                "const QDBusArgument argument = qvariant_cast<QDBusArgument>(value);"
            )
            self.assertIn(marker, text)
            bridge.write_text(
                text.replace(
                    marker,
                    "QDBusArgument argument = qvariant_cast<QDBusArgument>(value);",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell bridge authority contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_audio_receipt_demarshalling_must_use_read_side_argument(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            bridge = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = bridge.read_text(encoding="utf-8")
            marker = (
                "const QDBusArgument wire = arguments.at(0).value<QDBusArgument>();"
            )
            self.assertIn(marker, text)
            bridge.write_text(
                text.replace(
                    marker,
                    "QDBusArgument wire = arguments.at(0).value<QDBusArgument>();",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell bridge authority contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_audio_receipt_must_validate_dbus_structure_shape(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            bridge = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = bridge.read_text(encoding="utf-8")
            marker = "wire.currentType() != QDBusArgument::StructureType"
            self.assertIn(marker, text)
            bridge.write_text(text.replace(marker, "false", 1), encoding="utf-8")
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell bridge authority contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_session1_client_deadline_covers_bounded_authority_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            bridge = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = bridge.read_text(encoding="utf-8")
            marker = "constexpr int kEffectTimeoutMs = 10'000;"
            self.assertIn(marker, text)
            bridge.write_text(
                text.replace(marker, "constexpr int kEffectTimeoutMs = 5'000;", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Linura Shell bridge authority contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_bound_audio_draft_can_enter_fresh_pre_dispatch_revalidation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            source = root / "apps/linura-shell/bridge/audio_session_controller.cpp"
            text = source.read_text(encoding="utf-8")
            contract = "(!canApply() && !canCommitDraft())"
            self.assertIn(contract, text)
            source.write_text(
                text.replace(contract, "!canApply()", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "authority contract missing" in item and contract in item
                    for item in failures
                )
            )

    def test_quick_settings_apply_uses_bound_draft_capability(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml"
            )
            text = panel.read_text(encoding="utf-8")
            contract = "enabled: controller.canCommitDraft"
            self.assertIn(contract, text)
            panel.write_text(
                text.replace(contract, "enabled: controller.canApply", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Quick Settings shell panel contract missing" in item
                    for item in failures
                )
            )

    def test_control_center_is_bounded_and_scrollable_below_workstation_panel(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml"
            )
            text = panel.read_text(encoding="utf-8")
            marker = "contentHeight: controlColumn.implicitHeight + theme.spacingXl * 2"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "contentHeight: height", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Control Center shell panel contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_quick_settings_is_bounded_and_scrollable_below_workstation_panel(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = (
                root / "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml"
            )
            text = panel.read_text(encoding="utf-8")
            marker = "contentHeight: quickColumn.implicitHeight + theme.spacingXl * 2"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(marker, "contentHeight: height", 1), encoding="utf-8"
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Quick Settings shell panel contract missing" in item
                    and marker in item
                    for item in failures
                )
            )

    def test_command_palette_results_shrink_inside_post_panel_viewport(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = (
                "Layout.fillHeight: true\n"
                "                Layout.minimumHeight: theme.controlLg * 2\n"
                "                Layout.maximumHeight: 280"
            )
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, "Layout.preferredHeight: 280", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Command palette shell contract missing" in item
                    for item in failures
                )
            )

    def test_bounded_overlays_must_scroll_keyboard_focus_into_view(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            for relative in (
                "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml",
                "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml",
            ):
                panel = root / relative
                text = panel.read_text(encoding="utf-8")
                self.assertIn("function ensureVisible(item)", text)
                panel.write_text(
                    text.replace(
                        "function ensureVisible(item)",
                        "function lostEnsureVisible(item)",
                        1,
                    ),
                    encoding="utf-8",
                )
                failures = check_linura_shell.validate(root)
                self.assertTrue(
                    any("keep keyboard focus visible" in item for item in failures),
                    relative,
                )
                shutil.copy2(ROOT / relative, panel)

    def test_command_palette_compact_height_preserves_result_budget(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            palette = (
                root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
            )
            text = palette.read_text(encoding="utf-8")
            marker = "Layout.minimumHeight: theme.controlLg * 2"
            self.assertIn(marker, text)
            palette.write_text(
                text.replace(marker, "Layout.minimumHeight: 0", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any("compact-height result budget drifted" in item for item in failures)
            )

    def test_workspace_overflow_model_closure_cannot_skip_keyboard_fallback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = (
                "Qt.callLater(function() {\n"
                "                    panel.restoreKeyboardEntry(\n"
                "                        workspaceOverflowButton,"
            )
            self.assertEqual(text.count(marker), 1)
            guarded = (
                "Qt.callLater(function() {\n"
                "                    if (workspaceOverflowButton.visible)\n"
                "                        panel.restoreKeyboardEntry(\n"
                "                            workspaceOverflowButton,"
            )
            panel.write_text(
                text.replace(marker, guarded, 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertIn(
                "Workstation workspace overflow restoration must remain unconditional when its opener disappears",
                failures,
            )

    def test_workspace_overflow_uses_popup_specific_keyboard_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = (
                "panel.releaseKeyboardEntryForPopup()\n"
                "                            panel.openWorkspaceOverflow()"
            )
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(
                    marker,
                    "panel.releaseKeyboardEntry()\n"
                    "                            panel.openWorkspaceOverflow()",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel actions must release keyboard-entry ownership before handoff: workspace overflow"
                    in item
                    for item in failures
                )
            )

    def test_tray_popup_opening_uses_popup_specific_keyboard_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            panel = root / "apps/linura-shell/panel/WorkstationPanel.qml"
            text = panel.read_text(encoding="utf-8")
            marker = "onPopupInteractionStarted: panel.releaseKeyboardEntryForPopup()"
            self.assertIn(marker, text)
            panel.write_text(
                text.replace(
                    marker,
                    "onPopupInteractionStarted: panel.releaseKeyboardEntry()",
                    1,
                ),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "Workstation panel actions must release keyboard-entry ownership before handoff: tray popup"
                    in item
                    or ("Workstation panel contract missing" in item and marker in item)
                    for item in failures
                )
            )

    def test_system_tray_opening_emits_popup_specific_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            self._copy_fixture(root)
            tray = root / "apps/linura-shell/tray/SystemTrayView.qml"
            text = tray.read_text(encoding="utf-8")
            marker = "root.popupInteractionStarted()"
            self.assertIn(marker, text)
            tray.write_text(
                text.replace(marker, "root.interactionStarted()", 1),
                encoding="utf-8",
            )
            failures = check_linura_shell.validate(root)
            self.assertTrue(
                any(
                    "System tray contract missing" in item and marker in item
                    for item in failures
                )
            )


if __name__ == "__main__":
    unittest.main()
