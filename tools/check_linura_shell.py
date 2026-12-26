#!/usr/bin/env python3
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]

REQUIRED = (
    ".github/workflows/ci.yml",
    "apps/linura-shell/README.md",
    "apps/linura-shell/shell.qml",
    "apps/linura-shell/ui/README.md",
    "apps/linura-shell/ui/CMakeLists.txt",
    "apps/linura-shell/ui/LinuraTheme.qml",
    "apps/linura-shell/ui/LinuraIconButton.qml",
    "apps/linura-shell/ui/LinuraSwitch.qml",
    "apps/linura-shell/ui/LinuraTextField.qml",
    "apps/linura-shell/ui/LinuraActionRow.qml",
    "apps/linura-shell/ui/LinuraCard.qml",
    "apps/linura-shell/ui/LinuraStatus.qml",
    "apps/linura-shell/ui/LinuraDivider.qml",
    "apps/linura-shell/ui/LinuraPopover.qml",
    "apps/linura-shell/ui/LinuraDialog.qml",
    "apps/linura-shell/ui/LinuraSurface.qml",
    "apps/linura-shell/ui/LinuraText.qml",
    "apps/linura-shell/ui/LinuraButton.qml",
    "apps/linura-shell/ui/LinuraSlider.qml",
    "apps/linura-shell/plugins/control-center/manifest.json",
    "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml",
    "apps/linura-shell/plugins/quick-settings/manifest.json",
    "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml",
    "apps/linura-shell/plugins/session/DisplayControls.qml",
    "apps/linura-shell/plugins/session/SessionControls.qml",
    "apps/linura-shell/plugins/session/manifest.json",
    "apps/linura-shell/plugins/power/PowerControls.qml",
    "apps/linura-shell/plugins/power/manifest.json",
    "apps/linura-shell/plugins/command-palette/manifest.json",
    "apps/linura-shell/plugins/command-palette/CommandPalette.qml",
    "apps/linura-shell/plugins/notifications-osd/manifest.json",
    "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml",
    "apps/linura-shell/panel/WorkstationPanel.qml",
    "apps/linura-shell/tray/SystemTrayView.qml",
    "apps/linura-shell/status/WorkstationStatus.qml",
    "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml",
    "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml",
    "apps/linura-shell/bridge/CMakeLists.txt",
    "apps/linura-shell/bridge/audio_session_controller.h",
    "apps/linura-shell/bridge/audio_session_controller.cpp",
    "apps/linura-shell/bridge/session_controller.h",
    "apps/linura-shell/bridge/session_controller.cpp",
    "apps/linura-shell/bridge/display_report.h",
    "apps/linura-shell/bridge/display_report.cpp",
    "apps/linura-shell/bridge/session_receipt.h",
    "apps/linura-shell/bridge/session_receipt.cpp",
    "apps/linura-shell/plugins/session/DisplayControls.qml",
    "apps/linura-shell/plugins/session/SessionControls.qml",
    "apps/linura-shell/plugins/session/manifest.json",
    "apps/linura-shell/plugins/power/PowerControls.qml",
    "apps/linura-shell/plugins/power/manifest.json",
    "apps/linura-shell/org.linura.ControlCenter.desktop",
    "apps/linura-shell/org.linura.QuickSettings.desktop",
    "apps/linura-shell/org.linura.CommandPalette.desktop",
    "apps/linura-control-center/README.md",
    "contracts/components.toml",
    "contracts/v010-workstation-qualification.toml",
    "profiles/arch-hyprland-v1.toml",
    "design/tokens.json",
    "docs/design-system.md",
    "docs/architecture.md",
    "docs/qualification/v0.10.0.md",
    "packaging/arch/archiso/packages.linura",
    "packaging/arch/archiso/airootfs/etc/skel/.config/hypr/hyprland.lua",
    "packaging/systemd/user/linura-shell.service",
    "tools/image.py",
)

FORBIDDEN_QML = (
    "execDetached",
    "Quickshell.Services.Pipewire",
    "Quickshell.Bluetooth",
    "Quickshell.Networking",
    "Hyprland.dispatch(",
    "HyprlandIpc.dispatch(",
    "linuractl",
    "wpctl",
    "pactl",
    "systemctl",
    "sudo",
    "pkexec",
    "SetAudioOutputVolume",
    "volumeSlider.value =",
)

FORBIDDEN_BRIDGE = (
    "QProcess",
    "std::system",
    "system(",
    "popen(",
    "/usr/bin/",
    "linuractl",
    "wpctl",
    "pactl",
    "systemctl",
    "pkexec",
    "sudo ",
    "org.freedesktop.PolicyKit1",
    "refreshTimer_",
)

REQUIRED_BRIDGE = (
    "QML_ELEMENT",
    "Q_PROPERTY(bool active READ active WRITE setActive NOTIFY activeChanged)",
    "Q_PROPERTY(bool canCommitDraft READ canCommitDraft NOTIFY availabilityChanged)",
    "QDBusConnection::sessionBus()",
    '"org.linura.Control1"',
    '"/org/linura/Control1"',
    '"/org/linura/Session1"',
    '"org.linura.Session1"',
    '"Observe"',
    '"SetAudioOutputVolume"',
    '"audio:session:default-output"',
    '"operation:audio.output.set-session-volume"',
    "samePrecondition(",
    "sameIdentity(",
    "bool AudioSessionController::canCommitDraft() const",
    "draftBase_.value_or(*current_)",
    "ObservePurpose::PreApply",
    "ObservePurpose::PostApply",
    "const quint64 generation = ++observationGeneration_;",
    "generation != observationGeneration_",
    "void AudioSessionController::setActive(bool active)",
    "if (!active_ || busy())",
    "if (!active_ || !current_.has_value() || busy())",
    "freshnessTimer_.setSingleShot(true)",
    "armFreshnessExpiry(snapshot)",
    "control.setTimeout(kObserveTimeoutMs)",
    "session.setTimeout(kEffectTimeoutMs);",
    "QDBusPendingCall call = session.asyncCall(",
    "constexpr int kEffectTimeoutMs = 10'000;",
    "const QDBusArgument argument = qvariant_cast<QDBusArgument>(value);",
    "const QDBusArgument wire = arguments.at(0).value<QDBusArgument>();",
    "wire.currentType() != QDBusArgument::StructureType",
    "isBoundedControlFree(receipt.planId, 256)",
    'QStringLiteral("org.freedesktop.DBus.Error.ServiceUnknown")',
    'QStringLiteral("org.freedesktop.DBus.Error.NameHasNoOwner")',
    'QStringLiteral("org.freedesktop.DBus.Error.NoReply")',
    "isServiceUnavailableError(reply.errorName())",
    "retryTimer_.setSingleShot(true)",
    "retryTimer_.start(delay)",
    "kRetryInitialMs",
    "kRetryMaximumMs",
    "scheduleActiveRetry()",
    "bool dispatched = false;",
    "pending_.has_value() && !pending_->dispatched",
    "pending_->dispatched = true;",
    "constexpr int kPreApplyExpiredObservationRetries = 3;",
    "pending_->expiredObservationRetries",
    "pending_->expiredObservationRetries\n                        < kPreApplyExpiredObservationRetries",
    "++pending_->expiredObservationRetries;",
    "&& !pending_->dispatched\n                    && pending_->expiredObservationRetries",
    "observe(ObservePurpose::PreApply);",
    "(!canApply() && !canCommitDraft())",
    'QStringLiteral("Audio controls are inactive.")',
    "observe(ObservePurpose::PostApply)",
    "void lifecycleFeedback(",
    "void publishLifecycleFeedback(",
)

REQUIRED_CI = (
    "qml6-module-qtquick-controls=6.4.2+dfsg-4build3",
    "qml6-module-qtquick-layouts=6.4.2+dfsg-4build3",
    'ctest --test-dir "$build_dir" --output-on-failure',
    "cmake -S apps/linura-shell/bridge",
    "cmake --build",
    "cmake --install",
    "cmake -S apps/linura-shell/ui",
    'module_dir="$install_dir/lib/qt6/qml/org/linura/ShellBridge"',
    'bridge_plugin="$module_dir/liblinura-shell-bridgeplugin.so"',
    'bridge_backing="$module_dir/liblinura-shell-bridge.so"',
    'test -f "$module_dir/qmldir"',
    'test -f "$bridge_plugin"',
    'test -f "$bridge_backing"',
    'bridge_linkage="$(ldd "$bridge_plugin")"',
    "Linura ShellBridge QML plugin has unresolved installed dependencies",
    'grep -Fq "liblinura-shell-bridge.so => $bridge_backing" <<<"$bridge_linkage"',
    'ui_module_dir="$install_dir/lib/qt6/qml/org/linura/UI"',
    'ui_plugin="$ui_module_dir/liblinura-uiplugin.so"',
    'ui_backing="$ui_module_dir/liblinura-ui.so"',
    'test -f "$ui_module_dir/qmldir"',
    'test -f "$ui_plugin"',
    'test -f "$ui_backing"',
    'ui_linkage="$(ldd "$ui_plugin")"',
    "Linura UI QML plugin has unresolved installed dependencies",
    'grep -Fq "liblinura-ui.so => $ui_backing" <<<"$ui_linkage"',
    'QT_QML_IMPORT_PATH="$install_dir/lib/qt6/qml"',
    'QML_IMPORT_PATH="$install_dir/lib/qt6/qml"',
    'ctest --test-dir "$build_dir" --output-on-failure',
)

# The official Qt development packages and pinned QML modules must come from
# the exact dedicated apt-input-cache step, not a neighboring unrelated job.
REQUIRED_CI_PACKAGES = (
    "qt6-base-dev",
    "qt6-declarative-dev",
    "qml6-module-qtquick-controls=6.4.2+dfsg-4build3",
    "qml6-module-qtquick-layouts=6.4.2+dfsg-4build3",
)

REQUIRED_IMAGE_ASSETS = {
    "packaging/systemd/user/linura-shell.service": "usr/lib/systemd/user/linura-shell.service",
    "apps/linura-shell/shell.qml": "usr/share/linura/shell/shell.qml",
    "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml": "usr/share/linura/shell/plugins/control-center/ControlCenterPanel.qml",
    "apps/linura-shell/plugins/control-center/manifest.json": "usr/share/linura/shell/plugins/control-center/manifest.json",
    "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml": "usr/share/linura/shell/plugins/quick-settings/QuickSettingsPanel.qml",
    "apps/linura-shell/plugins/quick-settings/manifest.json": "usr/share/linura/shell/plugins/quick-settings/manifest.json",
    "apps/linura-shell/plugins/session/DisplayControls.qml": "usr/share/linura/shell/plugins/session/DisplayControls.qml",
    "apps/linura-shell/plugins/session/SessionControls.qml": "usr/share/linura/shell/plugins/session/SessionControls.qml",
    "apps/linura-shell/plugins/session/manifest.json": "usr/share/linura/shell/plugins/session/manifest.json",
    "apps/linura-shell/plugins/power/PowerControls.qml": "usr/share/linura/shell/plugins/power/PowerControls.qml",
    "apps/linura-shell/plugins/power/manifest.json": "usr/share/linura/shell/plugins/power/manifest.json",
    "apps/linura-shell/plugins/command-palette/CommandPalette.qml": "usr/share/linura/shell/plugins/command-palette/CommandPalette.qml",
    "apps/linura-shell/plugins/command-palette/manifest.json": "usr/share/linura/shell/plugins/command-palette/manifest.json",
    "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml": "usr/share/linura/shell/plugins/notifications-osd/LifecycleFeedback.qml",
    "apps/linura-shell/plugins/notifications-osd/manifest.json": "usr/share/linura/shell/plugins/notifications-osd/manifest.json",
    "apps/linura-shell/panel/WorkstationPanel.qml": "usr/share/linura/shell/panel/WorkstationPanel.qml",
    "apps/linura-shell/tray/SystemTrayView.qml": "usr/share/linura/shell/tray/SystemTrayView.qml",
    "apps/linura-shell/status/WorkstationStatus.qml": "usr/share/linura/shell/status/WorkstationStatus.qml",
    "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml": "usr/share/linura/shell/integrations/hyprland/WorkspaceNavigationController.qml",
    "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml": "usr/share/linura/shell/integrations/xdg/ApplicationLauncherController.qml",
    "apps/linura-shell/org.linura.ControlCenter.desktop": "usr/share/applications/org.linura.ControlCenter.desktop",
    "apps/linura-shell/org.linura.QuickSettings.desktop": "usr/share/applications/org.linura.QuickSettings.desktop",
    "apps/linura-shell/org.linura.CommandPalette.desktop": "usr/share/applications/org.linura.CommandPalette.desktop",
}

REQUIRED_IMAGE = (
    "build_shell_bridge(paths.staged, paths.bridge)",
    'UI_SDK_SOURCE = ROOT / "apps/linura-shell/ui"',
    'UI_SDK_BUILD = ROOT / ".artifacts/linura-ui-build"',
    "build_ui_sdk(paths.staged, paths.ui)",
    'shutil.copytree(OVERLAY / "airootfs", paths.staged / "airootfs", dirs_exist_ok=True)',
    'SHELL_BRIDGE_QT_MODULES = ("Qt6Core", "Qt6DBus", "Qt6Qml")',
    'UI_SDK_QT_MODULES = ("Qt6Core", "Qt6Qml", "Qt6Quick", "Qt6QuickControls2")',
    "dict.fromkeys(SHELL_BRIDGE_QT_MODULES + UI_SDK_QT_MODULES + SECURITY_OWNER_MODULES)",
    "have_qt_modules(DOCTOR_QT_MODULES)",
    "graphical-session.target.wants/linura-shell.service",
    "default.target.wants/linurad.service",
)


def validate(root: Path) -> list[str]:
    failures: list[str] = []

    for relative in REQUIRED:
        path = root / relative
        if not path.is_file() or path.is_symlink():
            failures.append(f"missing or non-regular Linura Shell file: {relative}")
    if failures:
        return failures

    contract = tomllib.loads(
        (root / "contracts/components.toml").read_text(encoding="utf-8")
    )
    components = {
        item["id"]: item
        for item in contract.get("component", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }

    shell_component = components.get("linura-shell")
    expected_shell = {
        "kind": "shell",
        "workspace_member": False,
        "maturity": "integrated-experimental",
        "activation_milestone": "v0.10.0",
        "release_artifact": False,
        "authority_role": "client",
    }
    if not isinstance(shell_component, dict):
        failures.append("component maturity contract is missing linura-shell")
    else:
        for key, value in expected_shell.items():
            if shell_component.get(key) != value:
                failures.append(f"linura-shell component {key} must remain {value!r}")

    control_center = components.get("linura-control-center")
    expected_control_center = {
        "kind": "planned-app",
        "workspace_member": False,
        "maturity": "roadmap-scaffold",
        "activation_milestone": "v0.10.0",
        "release_artifact": False,
        "authority_role": "client",
    }
    if not isinstance(control_center, dict):
        failures.append("component maturity contract is missing linura-control-center")
    else:
        for key, value in expected_control_center.items():
            if control_center.get(key) != value:
                failures.append(
                    f"standalone linura-control-center {key} must remain {value!r}"
                )

    profile = tomllib.loads(
        (root / "profiles/arch-hyprland-v1.toml").read_text(encoding="utf-8")
    )
    requirements = profile.get("requirements", {})
    if (
        not isinstance(requirements, dict)
        or requirements.get("quickshell") != ">=0.3.1"
    ):
        failures.append(
            "arch-hyprland-v1 must require quickshell >=0.3.1 for typed named/special workspace activation"
        )
    if not isinstance(requirements, dict) or requirements.get("systemd") != ">=255":
        failures.append(
            "arch-hyprland-v1 must require systemd >=255 for bounded user-session application launch brokering"
        )

    shell_qml = (root / "apps/linura-shell/shell.qml").read_text(encoding="utf-8")
    panel_qml = (
        root / "apps/linura-shell/plugins/control-center/ControlCenterPanel.qml"
    ).read_text(encoding="utf-8")
    quick_settings_qml = (
        root / "apps/linura-shell/plugins/quick-settings/QuickSettingsPanel.qml"
    ).read_text(encoding="utf-8")
    session_qml = (
        root / "apps/linura-shell/plugins/session/SessionControls.qml"
    ).read_text(encoding="utf-8")
    power_qml = (root / "apps/linura-shell/plugins/power/PowerControls.qml").read_text(
        encoding="utf-8"
    )
    displays = (
        root / "apps/linura-shell/plugins/session/DisplayControls.qml"
    ).read_text(encoding="utf-8")
    display_report = (root / "apps/linura-shell/bridge/display_report.cpp").read_text(
        encoding="utf-8"
    )
    session_client = (
        root / "apps/linura-shell/bridge/session_controller.cpp"
    ).read_text(encoding="utf-8")
    session_receipt = (root / "apps/linura-shell/bridge/session_receipt.cpp").read_text(
        encoding="utf-8"
    )
    palette_qml = (
        root / "apps/linura-shell/plugins/command-palette/CommandPalette.qml"
    ).read_text(encoding="utf-8")
    lifecycle_feedback_qml = (
        root / "apps/linura-shell/plugins/notifications-osd/LifecycleFeedback.qml"
    ).read_text(encoding="utf-8")
    workstation_panel_qml = (
        root / "apps/linura-shell/panel/WorkstationPanel.qml"
    ).read_text(encoding="utf-8")
    system_tray_qml = (root / "apps/linura-shell/tray/SystemTrayView.qml").read_text(
        encoding="utf-8"
    )
    workstation_status_qml = (
        root / "apps/linura-shell/status/WorkstationStatus.qml"
    ).read_text(encoding="utf-8")
    linura_text_qml = (root / "apps/linura-shell/ui/LinuraText.qml").read_text(
        encoding="utf-8"
    )
    workspace_controller_qml = (
        root
        / "apps/linura-shell/integrations/hyprland/WorkspaceNavigationController.qml"
    ).read_text(encoding="utf-8")
    application_controller_qml = (
        root / "apps/linura-shell/integrations/xdg/ApplicationLauncherController.qml"
    ).read_text(encoding="utf-8")
    ui_qml = "\n".join(
        (root / relative).read_text(encoding="utf-8")
        for relative in (
            "apps/linura-shell/ui/LinuraTheme.qml",
            "apps/linura-shell/ui/LinuraSurface.qml",
            "apps/linura-shell/ui/LinuraText.qml",
            "apps/linura-shell/ui/LinuraButton.qml",
            "apps/linura-shell/ui/LinuraSlider.qml",
            "apps/linura-shell/ui/LinuraIconButton.qml",
            "apps/linura-shell/ui/LinuraSwitch.qml",
            "apps/linura-shell/ui/LinuraTextField.qml",
            "apps/linura-shell/ui/LinuraActionRow.qml",
            "apps/linura-shell/ui/LinuraCard.qml",
            "apps/linura-shell/ui/LinuraStatus.qml",
            "apps/linura-shell/ui/LinuraDivider.qml",
            "apps/linura-shell/ui/LinuraPopover.qml",
            "apps/linura-shell/ui/LinuraDialog.qml",
        )
    )
    combined_qml = (
        shell_qml
        + "\n"
        + panel_qml
        + "\n"
        + quick_settings_qml
        + "\n"
        + palette_qml
        + "\n"
        + lifecycle_feedback_qml
        + "\n"
        + workstation_panel_qml
        + "\n"
        + system_tray_qml
        + "\n"
        + workstation_status_qml
        + "\n"
        + workspace_controller_qml
        + "\n"
        + application_controller_qml
        + "\n"
        + ui_qml
        + "\n"
        + displays
        + "\n"
        + session_qml
        + "\n"
        + power_qml
    )

    for fragment in FORBIDDEN_BRIDGE + (
        "BeginDisplayLayout",
        "ConfirmDisplayLayout",
        "RevertDisplayLayout",
        "S21Qualification1",
        "org.freedesktop.login1",
        "org.linura.Executor",
        "org.linura.SecurityOwner",
    ):
        if fragment in session_client or fragment in display_report:
            failures.append(
                f"S17 shell client must not acquire native or privileged authority: {fragment}"
            )
    for fragment in (
        'QStringLiteral("unix:path=/run/dbus/system_bus_socket")',
        'QStringLiteral("ConvergeSessionLock")',
        'QStringLiteral("ConvergeSessionTransition")',
        'QStringLiteral("RecoverSessionTransition")',
        'QStringLiteral("RecoverSessionLock")',
        "if (busy_ || hasPending()",
        "if (!retain(operation, LockRequest))",
        "if (!retain(operation, TransitionRequest))",
        "if (!retain(operation, ProtectiveSettingRequest, resource, enabled))",
        'QStringLiteral("ConfigureProtectiveLock")',
        'QStringLiteral("GetProtectiveLockSettingRequestStatus")',
        "file.setDirectWriteFallback(false)",
        "file.size() > 1024",
        'message.signature() != QStringLiteral("(sssssssssbas)")',
        "validSessionReceipt(receipt, requestId(), expectedResource, kind_ == TransitionRequest)",
    ):
        if fragment not in " ".join(session_client.split()):
            failures.append(f"S17 shell client safety contract missing: {fragment}")
    reload_body = session_client.split("void SessionController::loadTracking()", 1)[
        -1
    ].split("bool SessionController::retain", 1)[0]
    recovery_body = session_client.split("void SessionController::recover()", 1)[
        -1
    ].split("\nvoid SessionController::", 1)[0]
    for name, body in (("reload", reload_body), ("recovery", recovery_body)):
        if any(
            effect in body
            for effect in (
                "convergeLock(",
                "convergeTransition(",
                "ConvergeSession",
                "ConfigureProtectiveLock",
                "request(",
            )
        ):
            failures.append(f"S17 shell {name} must never resume or replay effects")
    consent_body = session_client.split(
        "void SessionController::configureProtectiveLock(", 1
    )[-1].split("\nvoid SessionController::", 1)[0]
    retained_consent = consent_body.find(
        "retain(operation, ProtectiveSettingRequest, resource, enabled)"
    )
    if retained_consent < 0 or not retained_consent < consent_body.find(
        'call(QStringLiteral("ConfigureProtectiveLock")'
    ):
        failures.append(
            "S17 consent must retain exact request material before its write"
        )
    for fragment in (
        'r.verification == QStringLiteral("satisfied")',
        'r.state == QStringLiteral("committed")',
        "r.stages == stages",
        "(r.recovered || !r.disposition.isEmpty())",
        "(resource.isEmpty() || r.resource == resource)",
    ):
        if fragment not in session_receipt:
            failures.append(f"S17 shell completion contract missing: {fragment}")
    sleep_status_body = session_client.split(
        "void SessionController::refreshNativeSleepStatus()", 1
    )[-1].split("void SessionController::refreshIdleAdvisoryPreference()", 1)[0]
    for fragment in (
        "if (nativeSleepQueryPending_ || nativeIdleQueryPending_ || "
        "idlePreferenceQueryPending_ ||",
        "idlePreferenceBusy_)",
        "nativeSleepQueryPending_ = true;",
        "nativeSleepQueryPending_ = false;",
        'QStringLiteral("GetOwnNativeSleepGateStatus")',
        'reply.signature() == QStringLiteral("(ss)")',
        "validNativeSleepGateStatus(epoch, state)",
        "refreshNativeIdleStatus();",
        "2000",
    ):
        if fragment not in sleep_status_body:
            failures.append(
                f"S17 sleep diagnostics safety contract missing: {fragment}"
            )
    if "timer->setInterval(5000)" not in session_client:
        failures.append(
            "S17 sleep diagnostics must retain the bounded polling interval"
        )
    if any(
        effect in sleep_status_body
        for effect in (
            "convergeLock(",
            "convergeTransition(",
            "ConvergeSession",
            "ConfigureProtectiveLock",
            "AcknowledgeSession",
            "request(",
        )
    ):
        failures.append(
            "S17 sleep diagnostics must never initiate or acknowledge effects"
        )
    for fragment, body in (
        ("SessionController {", shell_qml),
        ("sessionController: managedSessionController", shell_qml),
        ("Session.SessionControls {", quick_settings_qml),
        ("Session.SessionControls {", panel_qml),
        ("controller: root.sessionController", panel_qml),
        ("DisplayControls {", session_qml),
        ("root.controller.inspectDisplayRequest(request.text)", displays),
        ("root.controller.refreshDisplays()", displays),
        ('QStringLiteral("GetOwnDisplaySnapshot")', session_client),
        ('QStringLiteral("GetDisplayLayoutStatus")', session_client),
        ("generation != displayGeneration_", session_client),
        ("now - report.observed >= report.validFor", display_report),
        ("if (!enabled || !transition.reviewing", power_qml),
        ("controller: root.sessionController", quick_settings_qml),
        ("Power.PowerControls {", session_qml),
        ("root.controller.recover()", session_qml),
        ("root.controller.forgetTracking()", session_qml),
        ("LinuraDialog {", session_qml),
    ):
        if fragment not in body:
            failures.append(f"S17 first-party session integration missing: {fragment}")
    for action in ("Suspend", "Logout", "Reboot", "PowerOff"):
        if f"SessionController.{action}" not in power_qml:
            failures.append(f"S17 first-party power action missing: {action}")
    for name, expected_operations in (
        ("session", ["operation:session.lock.set-secure"]),
        (
            "power",
            [
                "operation:session.suspend",
                "operation:session.logout",
                "operation:session.reboot",
                "operation:session.power-off",
            ],
        ),
    ):
        manifest = json.loads(
            (root / f"apps/linura-shell/plugins/{name}/manifest.json").read_text(
                encoding="utf-8"
            )
        )
        if (
            manifest.get("authority") != "none"
            or manifest.get("trust") != "first-party"
            or "capabilities" in manifest
            or manifest.get("registered_operations") != expected_operations
        ):
            failures.append(
                f"S17 {name} manifest must remain authority-free and exactly operation-bound"
            )

    for fragment in (
        "import Quickshell",
        "import Quickshell.Hyprland",
        "import org.linura.ShellBridge 1.0",
        'import "plugins/quick-settings"',
        'import "plugins/command-palette"',
        'import "plugins/notifications-osd" as Feedback',
        'import "panel" as Panel',
        'import "integrations/hyprland"',
        'import "integrations/xdg"',
        "ShellRoot {",
        "IpcHandler {",
        'target: "linura.shell"',
        "function toggleQuickSettings()",
        "function toggleCommandPalette()",
        "GlobalShortcut {",
        'appid: "linura"',
        'name: "workstationPanel"',
        'description: "Focus Linura workstation panel"',
        "onPressed: workstationPanel.focusPanelOnScreen(shell.defaultOverlayScreen())",
        'name: "quickSettings"',
        'name: "commandPalette"',
        "ControlCenterPanel {",
        "QuickSettingsPanel {",
        "WorkspaceNavigationController {",
        "ApplicationLauncherController {",
        "onLaunchCompleted: (status, requestGeneration) =>",
        "commandPalette.completeApplicationRequest(status, requestGeneration)",
        "active: shell.controlCenterOpen || shell.quickSettingsOpen",
        "onLifecycleFeedback: (presentationGeneration, operationKey, phase, outcome,",
        "observedValuePercent, observedValueValid, finalOutcome) =>",
        "lifecycleFeedback.present(",
        "Feedback.LifecycleFeedback {",
        "id: lifecycleFeedback",
        "Panel.WorkstationPanel {",
        "id: workstationPanel",
        "workspaceModel: workspaceNavigation.workspaceEntries",
        "property var overlayScreen: null",
        "property int lifecycleFeedbackGeneration: 0",
        "property var lifecycleFeedbackScreen: null",
        "function defaultOverlayScreen()",
        "function presentLifecycleFeedback(",
        'if (phase === "preparing")',
        "shell.lifecycleFeedbackGeneration = presentationGeneration",
        "shell.lifecycleFeedbackScreen =",
        "shell.overlayScreen ? shell.overlayScreen : shell.defaultOverlayScreen()",
        "const focusedMonitor = Hyprland.focusedMonitor",
        "Hyprland.monitorFor(screen) === focusedMonitor",
        "shell.showControlCenterOnScreen(shell.defaultOverlayScreen())",
        "shell.showQuickSettingsOnScreen(shell.defaultOverlayScreen())",
        "shell.showCommandPaletteOnScreen(shell.defaultOverlayScreen())",
        "presentationGeneration !== shell.lifecycleFeedbackGeneration",
        "shell.presentLifecycleFeedback(",
        "function selectOverlayScreen(screen)",
        "function showControlCenterOnScreen(screen)",
        "function showQuickSettingsOnScreen(screen)",
        "function showCommandPaletteOnScreen(screen)",
        "onCommandPaletteRequested: screen => shell.showCommandPaletteOnScreen(screen)",
        "onQuickSettingsRequested: screen => shell.showQuickSettingsOnScreen(screen)",
        "onControlCenterRequested: screen => shell.showControlCenterOnScreen(screen)",
        "onWorkspaceRequested: workspaceId => workspaceNavigation.activateWorkspace(workspaceId)",
        "topInset: workstationPanel.panelHeight",
        "CommandPalette {",
        "onQuickSettingsRequested: shell.showQuickSettingsOnScreen(shell.overlayScreen)",
        "workspaceCatalog: workspaceNavigation.workspaceEntries",
        "applicationCatalog: applicationLauncher.applicationEntries",
        "onWorkspaceRequested: workspaceId =>",
        "workspaceNavigation.activateWorkspace(workspaceId)",
        "commandPalette.completeWorkspaceRequest(activated)",
        "onApplicationRequested: (applicationId, requestGeneration) =>",
        "const status = applicationLauncher.launchApplication(",
        'if (status !== "accepted")',
        "commandPalette.completeApplicationRequest(status, requestGeneration)",
    ):
        if fragment not in shell_qml:
            failures.append(f"Linura Shell root contract missing: {fragment}")

    for fragment in (
        "Variants {",
        "model: Quickshell.screens",
        "screen: modelData",
        "property var trayItemModelOverride: null",
        "property int statusClockPrecision: SystemClock.Minutes",
        "readonly property int panelHeight: 56",
        "readonly property int screenCount: Quickshell.screens.length",
        "readonly property int instantiatedPanelCount: panels.instances.length",
        "function panelInstance(index)",
        "function panelScreenMatches(index)",
        "function panelWidth(index)",
        "function panelHeightActual(index)",
        "function panelScreenWidth(index)",
        "function panelExclusiveZone(index)",
        "function panelExclusionNormal(index)",
        "function panelAnchorsValid(index)",
        "function activateCommandPaletteControl(index)",
        "function activateQuickSettingsControl(index)",
        "function activateControlCenterControl(index)",
        "function activateWorkspaceControl(index, workspaceId)",
        "function focusPanelInstance(target)",
        "function focusPanel(index)",
        "function focusPanelOnScreen(screen)",
        "instance && instance !== target",
        "instance.releaseKeyboardEntry()",
        "return target.focusKeyboardEntry()",
        "function panelKeyboardEntryFocused(index)",
        "function panelKeyboardNavigationActive(index)",
        "function statusTimeText()",
        "function statusDateText()",
        "function statusTimestampMs()",
        "function statusTimeRendered(index)",
        "function trayItemCount(index)",
        "function trayOverflowCount(index)",
        "function activateTrayInlineControl(index, itemIndex)",
        "function openTrayOverflowControl(index)",
        "function focusTrayOverflowButtonControl(index)",
        "function cancelTrayOverflowControl(index)",
        "function trayOverflowVisible(index)",
        "function trayOverflowButtonFocused(index)",
        "function activateTrayOverflowControl(index, itemIndex)",
        "property bool keyboardNavigationActive: false",
        "property bool keyboardReleasePending: false",
        "function restoreKeyboardEntry(control, reason)",
        "function focusKeyboardEntry()",
        "function releaseKeyboardEntry()",
        "function releaseKeyboardEntryForPopup()",
        "function trayOverflowReadinessState(index, itemIndex)",
        "function trayOverflowReadinessState(index)",
        "function keyboardEntryFocused()",
        "&& commandPaletteButton.activeFocus\n                    && commandPaletteButton.Window.active",
        "panel.keyboardNavigationActive = true",
        "target.forceActiveFocus(reason)",
        "return restoreKeyboardEntry(",
        "Qt.ShortcutFocusReason",
        "WlrKeyboardFocus.Exclusive",
        "WlrKeyboardFocus.None",
        "WlrKeyboardFocus.OnDemand",
        "id: keyboardReleaseTimer",
        "onTriggered: panel.keyboardReleasePending = false",
        "enabled: panel.keyboardNavigationActive",
        "onActivated: panel.releaseKeyboardEntry()",
        "function controlIsUsable(control)",
        "function activateControl(control)",
        "control.click()",
        "id: commandPaletteButton",
        "id: workspaceRepeater",
        "id: quickSettingsButton",
        "id: controlCenterButton",
        "id: panels",
        "exclusiveZone: root.panelHeight",
        'WlrLayershell.namespace: "linura-workstation-panel"',
        "WlrLayershell.layer: WlrLayer.Top",
        "WlrLayershell.keyboardFocus: panel.keyboardReleasePending",
        "? WlrKeyboardFocus.None",
        ": panel.keyboardNavigationActive",
        "? WlrKeyboardFocus.Exclusive",
        ": WlrKeyboardFocus.OnDemand",
        "signal commandPaletteRequested(var screen)",
        "signal quickSettingsRequested(var screen)",
        "signal controlCenterRequested(var screen)",
        "signal workspaceRequested(int workspaceId)",
        "Tray.SystemTrayView {",
        "Status.WorkstationStatus {",
        "readonly property int workspaceInlineLimit:",
        "readonly property int trayInlineLimit:",
        "readonly property int workspaceOverflowCount:",
        "function focusedWorkspaceIndex()",
        "function workspaceIsInline(index)",
        "focusedIndex >= limit",
        "id: workspaceOverflowButton",
        'qsTr("Show %1 more workspaces")',
        "PopupWindow {",
        "id: workspaceOverflowWindow",
        "anchor.item: workspaceOverflowButton",
        "anchor.adjustment: PopupAdjustment.All",
        "surfaceFormat.opaque: false",
        "grabFocus: true",
        "id: workspaceFocusRetry",
        "repeat: true",
        "++attempts >= 20",
        "workspaceOverflowWindow.visible = false",
        "id: workspaceOverflowRepeater",
        "function focusFirstWorkspaceOverflowEntry()",
        "return item.Window.active",
        "return item.activeFocus && item.Window.active",
        "workspaceOverflowWindow.backingWindowVisible",
        "onBackingWindowVisibleChanged:",
        "function dismissWorkspaceOverflow()",
        "function keyboardRestoreTarget(control)",
        "const target = keyboardRestoreTarget(control)",
        'sequence: "Escape"',
        "context: Qt.WindowShortcut",
        "Keys.onEscapePressed: event =>",
        "Keys.onShortcutOverride: event =>",
        "event.accepted = event.key === Qt.Key_Escape",
        "panel.dismissWorkspaceOverflow()",
        "id: workspaceOverflowFlickable",
        "function ensureVisible(item)",
        "workspaceOverflowFlickable.ensureVisible(workspaceOverflowEntry)",
        "panel.restoreKeyboardEntry(",
        "workspaceOverflowButton,",
        "Qt.TabFocusReason",
        "visible: panel.workspaceIsInline(index)",
        "visible: !panel.workspaceIsInline(index)",
        "id: systemTray",
        "inlineItemLimit: panel.trayInlineLimit",
        "itemModelOverride: root.trayItemModelOverride",
        "onInteractionStarted: panel.releaseKeyboardEntry()",
        "onPopupInteractionStarted: panel.releaseKeyboardEntryForPopup()",
        "onKeyboardReturnRequested: control =>",
        "panel.restoreKeyboardEntry(control, Qt.TabFocusReason)",
        "id: centerZone",
        "Layout.fillWidth: true",
        "model: root.workspaceModel",
        "root.workspaceRequested(modelData.id)",
        "root.commandPaletteRequested(panel.screen)",
        "root.quickSettingsRequested(panel.screen)",
        "root.controlCenterRequested(panel.screen)",
    ):
        if fragment not in workstation_panel_qml:
            failures.append(f"Workstation panel contract missing: {fragment}")

    if workstation_panel_qml.count("model: root.workspaceModel") != 2:
        failures.append(
            "Workstation panel must project one bounded inline workspace model and one overflow model"
        )
    if workstation_panel_qml.count("PopupWindow {") != 1:
        failures.append(
            "Workstation workspace overflow must use one screen-adjusted PopupWindow"
        )
    if "HyprlandFocusGrab {" in workstation_panel_qml:
        failures.append(
            "Workstation workspace overflow must not combine native popup grabbing with a separate Hyprland focus grab"
        )
    if (
        workstation_panel_qml.count('sequence: "Escape"') != 1
        or workstation_panel_qml.count("Keys.onEscapePressed: event =>") != 1
    ):
        failures.append(
            "Workstation panel must provide Escape for keyboard entry and workspace overflow"
        )
    if (
        workstation_panel_qml.count(
            "workspaceOverflowFlickable.ensureVisible(workspaceOverflowEntry)"
        )
        != 1
    ):
        failures.append(
            "Workstation workspace overflow must scroll the focused action into view"
        )
    workspace_keyboard_restore = (
        "panel.restoreKeyboardEntry(\n"
        "                        workspaceOverflowButton,\n"
        "                        Qt.TabFocusReason\n"
        "                    )"
    )
    if workstation_panel_qml.count(workspace_keyboard_restore) != 1:
        failures.append(
            "Workstation workspace overflow cancellation must restore compositor keyboard mode and focus through the opener-or-fallback path"
        )
    if "if (workspaceOverflowButton.visible)" in workstation_panel_qml:
        failures.append(
            "Workstation workspace overflow restoration must remain unconditional when its opener disappears"
        )

    if (
        workstation_panel_qml.count(
            "Qt.callLater(panel.focusFirstWorkspaceOverflowEntry)"
        )
        != 2
    ):
        failures.append(
            "Workstation workspace focus must follow native popup visibility and backing-window mapping"
        )

    workspace_external_dismissal = (
        "onVisibleChanged: {\n"
        "                    if (visible) {\n"
        "                        Qt.callLater(panel.focusFirstWorkspaceOverflowEntry)\n"
        "                    } else {\n"
        "                        workspaceFocusRetry.stop()\n"
        "                        panel.releaseKeyboardEntry()"
    )
    workspace_activation_handoff = (
        "onClicked: {\n"
        "                                    panel.releaseKeyboardEntry()\n"
        "                                    root.workspaceRequested(modelData.id)"
    )
    if (
        workspace_external_dismissal not in workstation_panel_qml
        or workspace_activation_handoff not in workstation_panel_qml
    ):
        failures.append(
            "Workstation workspace popup must release temporary no-keyboard mode on dismissal and activation"
        )

    workspace_model_closure = (
        "onWorkspaceOverflowCountChanged: {\n"
        "                if (workspaceOverflowCount === 0 && workspaceOverflowWindow.visible)\n"
        "                    panel.dismissWorkspaceOverflow()\n"
        "            }"
    )
    if workspace_model_closure not in workstation_panel_qml:
        failures.append(
            "Workstation workspace overflow model-driven closure must restore the keyboard session"
        )

    keyboard_restore_fallback = (
        "function keyboardRestoreTarget(control) {\n"
        "                if (controlIsUsable(control))\n"
        "                    return control\n"
        "                if (controlIsUsable(commandPaletteButton))\n"
        "                    return commandPaletteButton\n"
        "                return null\n"
        "            }"
    )
    if keyboard_restore_fallback not in workstation_panel_qml:
        failures.append(
            "Workstation panel keyboard restoration must fall back to a stable visible control when an opener disappears"
        )

    if (
        "Layout.preferredWidth: Math.max(leftGroup.implicitWidth, rightGroup.implicitWidth)"
        in workstation_panel_qml
    ):
        failures.append(
            "Workstation panel side groups must not mirror unbounded implicit widths"
        )

    popup_keyboard_release = (
        "function releaseKeyboardEntryForPopup() {\n"
        "                keyboardReleaseTimer.stop()\n"
    )
    popup_release_start = workstation_panel_qml.find(
        "function releaseKeyboardEntryForPopup()"
    )
    popup_release_end = workstation_panel_qml.find("function keyboardEntryFocused()")
    popup_release_body = (
        workstation_panel_qml[popup_release_start:popup_release_end]
        if 0 <= popup_release_start < popup_release_end
        else ""
    )
    if (
        popup_keyboard_release not in workstation_panel_qml
        or "panel.keyboardNavigationActive =" in popup_release_body
        or "panel.keyboardReleasePending = false" not in popup_release_body
        or "panel.keyboardReleasePending = true" in popup_release_body
    ):
        failures.append(
            "Workstation native popup handoff must preserve the parent keyboard mode without dropping the parent seat focus"
        )

    keyboard_handoff_fragments = (
        (
            "command palette",
            "panel.releaseKeyboardEntry()\n"
            "                            root.commandPaletteRequested(panel.screen)",
        ),
        (
            "workspace activation",
            "panel.releaseKeyboardEntry()\n"
            "                                root.workspaceRequested(modelData.id)",
        ),
        (
            "workspace overflow",
            "panel.releaseKeyboardEntryForPopup()\n"
            "                            panel.openWorkspaceOverflow()",
        ),
        (
            "tray popup",
            "onPopupInteractionStarted: panel.releaseKeyboardEntryForPopup()",
        ),
        (
            "tray interaction",
            "onInteractionStarted: panel.releaseKeyboardEntry()",
        ),
        (
            "Quick Settings",
            "panel.releaseKeyboardEntry()\n"
            "                            root.quickSettingsRequested(panel.screen)",
        ),
        (
            "Control Center",
            "panel.releaseKeyboardEntry()\n"
            "                            root.controlCenterRequested(panel.screen)",
        ),
    )
    for handoff_name, fragment in keyboard_handoff_fragments:
        if fragment not in workstation_panel_qml:
            failures.append(
                "Workstation panel actions must release keyboard-entry ownership before handoff"
                f": {handoff_name}"
            )

    for fragment in (
        "import Quickshell",
        "import Quickshell.Services.SystemTray",
        "signal interactionStarted()",
        "signal popupInteractionStarted()",
        "signal keyboardReturnRequested(var control)",
        "property int inlineItemLimit: 4",
        "property var itemModelOverride: null",
        "readonly property var itemModel:",
        "itemModelOverride === null ? SystemTray.items : itemModelOverride",
        "itemModelOverride === null ? SystemTray.items.values.length : itemModelOverride.length",
        "readonly property int effectiveInlineItemLimit: Math.max(1, inlineItemLimit)",
        "readonly property int overflowCount: Math.max(0, itemCount - effectiveInlineItemLimit)",
        "visible: itemCount > 0",
        "visible: index < root.effectiveInlineItemLimit",
        "visible: index >= root.effectiveInlineItemLimit",
        "id: overflowButton",
        'qsTr("Show %1 more tray items")',
        "PopupWindow {",
        "id: overflowWindow",
        "anchor.item: overflowButton",
        "anchor.adjustment: PopupAdjustment.All",
        "surfaceFormat.opaque: false",
        "grabFocus: true",
        "id: overflowFocusRetry",
        "repeat: true",
        "++attempts >= 20",
        "Qt.callLater(root.focusFirstOverflowEntry)",
        "function overflowReadinessState(index)",
        "onBackingWindowVisibleChanged:",
        "overflowWindow.backingWindowVisible",
        "nativeGrabRequested=",
        "nativeActive=",
        "root.overflowKeyboardReturnPending = returnKeyboardFocus === true",
        "if (!root.overflowKeyboardReturnPending)\n                    root.interactionStarted()",
        "function restoreKeyboardAfterNativeUnmap()",
        "if (root.overflowKeyboardReturnPending\n                && !overflowWindow.visible\n                && !overflowWindow.backingWindowVisible)",
        "Qt.callLater(root.restoreKeyboardAfterNativeUnmap)",
        "return overflowButton.activeFocus && overflowButton.Window.active",
        "return first.activeFocus && first.Window.active",
        "return entry.Window.active",
        "&& entry.Window.active\n            && entry.width > 0 && entry.height > 0",
        "root.interactionStarted()",
        "return overflowWindow.grabFocus",
        "id: overflowRepeater",
        "function dismissOverflow(returnKeyboardFocus)",
        "function activateInlineControl(index)",
        "function openOverflowControl()",
        "function focusOverflowButtonControl()",
        "if (root.overflowButtonFocused())\n            return true",
        "overflowButton.forceActiveFocus(Qt.TabFocusReason)",
        "function cancelOverflowControl()",
        "function overflowIsVisible()",
        "function overflowButtonFocused()",
        "function activateOverflowControl(index)",
        "Keys.onEscapePressed: event =>",
        "Keys.onShortcutOverride: event =>",
        "event.accepted = event.key === Qt.Key_Escape",
        "id: overflowFlickable",
        "function ensureVisible(item)",
        "overflowFlickable.ensureVisible(overflowEntry)",
        "root.keyboardReturnRequested(overflowButton)",
        "root.popupInteractionStarted()",
        "id: inlineRepeater",
        "model: root.itemModel",
        "function boundedText(",
        "id: entryToolTip",
        "contentItem: Label {",
        "text: entryToolTip.text",
        "textFormat: Text.PlainText",
        "clean.length <= 128",
        "item.activate()",
        "item.secondaryActivate()",
        "function secondaryAction()",
        'qsTr("Shift+Enter activates the secondary tray action.")',
        "(event.modifiers & Qt.ShiftModifier) !== 0",
        "entry.secondaryAction()",
        "!hostWindow.contentItem",
        "hostWindow.contentItem.mapFromItem(anchorItem, 0, anchorItem.height)",
        "item.display(",
        "hostWindow,",
        "root.openMenu(entry.modelData, entry, root.panelWindow)",
        "root.openMenu(modelData, overflowEntry, overflowWindow)",
        "if (hostWindow === overflowWindow)\n            root.popupInteractionStarted()",
        "item.onlyMenu",
        "item.hasMenu",
        "Accessible.role: Accessible.Button",
        "Accessible.focusable: visible",
        "Accessible.onPressAction: entry.primaryAction()",
        "Keys.onReturnPressed: event =>",
        "Keys.onEnterPressed: event =>",
        "Keys.onSpacePressed: event =>",
        "Keys.onPressed: event =>",
        "event.key === Qt.Key_Menu",
        "event.key === Qt.Key_F10",
        "Qt.ShiftModifier",
    ):
        if fragment not in system_tray_qml:
            failures.append(f"System tray contract missing: {fragment}")

    if system_tray_qml.count("Qt.callLater(root.focusFirstOverflowEntry)") != 2:
        failures.append(
            "System tray focus must respond to native popup visibility and backing-window mapping"
        )

    native_menu_host_lifetime = (
        "root.openMenu(modelData, overflowEntry, overflowWindow)\n"
        "                                overflowWindow.visible = false"
    )
    if native_menu_host_lifetime in system_tray_qml:
        failures.append(
            "System tray overflow must keep its mapped host alive while a native menu is open"
        )
    for fragment in (
        "if (item.onlyMenu) {\n"
        "            root.openMenu(item, anchorItem, hostWindow)\n"
        "            return false",
        "const shouldDismiss = root.primaryAction(",
        "if (shouldDismiss)\n                                root.dismissOverflow()",
    ):
        if fragment not in system_tray_qml:
            failures.append(
                f"System tray overflow menu-lifetime contract missing: {fragment}"
            )

    if system_tray_qml.count("model: root.itemModel") != 2:
        failures.append(
            "System tray must project one bounded inline model and one overflow model from the production-default item source"
        )
    if system_tray_qml.count("visible: index < root.effectiveInlineItemLimit") != 1:
        failures.append(
            "System tray inline presentation must remain bounded by inlineItemLimit"
        )
    if system_tray_qml.count("visible: index >= root.effectiveInlineItemLimit") != 1:
        failures.append(
            "System tray overflow must retain every item excluded from the inline budget"
        )
    if system_tray_qml.count("PopupWindow {") != 1:
        failures.append("System tray overflow must use one screen-adjusted PopupWindow")
    if "HyprlandFocusGrab {" in system_tray_qml:
        failures.append(
            "System tray overflow must not combine native popup grabbing with a separate Hyprland focus grab"
        )
    if (
        system_tray_qml.count("Keys.onEscapePressed: event =>") != 1
        or 'sequence: "Escape"' in system_tray_qml
    ):
        failures.append(
            "System tray overflow must provide exactly one Escape cancellation path"
        )
    # Qt's WindowShortcut matcher walks QObject parents until a QQuickItem
    # supplies its native window. Quickshell window proxies do not supply it.
    shortcut_hosts = (
        (
            workstation_panel_qml,
            "spacing: theme.spacingSm",
            "id: leftGroup",
            "onActivated: panel.releaseKeyboardEntry()",
        ),
    )
    for text, start, end, activation in shortcut_hosts:
        host = text.split(start, 1)[-1].split(end, 1)[0] if start in text else ""
        if 'sequence: "Escape"' not in host or activation not in host:
            failures.append(
                "Workstation Escape shortcut must bind to its native window content item"
            )
    for text, entry, cancellation in (
        (system_tray_qml, "id: overflowEntry", "root.dismissOverflow(true)"),
        (
            workstation_panel_qml,
            "id: workspaceOverflowEntry",
            "panel.dismissWorkspaceOverflow()",
        ),
    ):
        control = text.split(entry, 1)[-1] if entry in text else ""
        handler = (
            "Keys.onEscapePressed: event => {\n"
            + (
                "                            "
                if entry == "id: overflowEntry"
                else "                                    "
            )
            + "if (!event.isAutoRepeat)\n"
            + (
                "                                "
                if entry == "id: overflowEntry"
                else "                                        "
            )
            + cancellation
        )
        if (
            handler not in control
            or "event.accepted = event.key === Qt.Key_Escape" not in control
        ):
            failures.append(
                "Popup Escape must be handled once by its focused native action row"
            )
    if system_tray_qml.count("overflowFlickable.ensureVisible(overflowEntry)") != 1:
        failures.append("System tray overflow must scroll the focused action into view")
    if system_tray_qml.count("Qt.callLater(root.restoreKeyboardAfterNativeUnmap)") != 2:
        failures.append(
            "System tray contract missing: Qt.callLater(root.restoreKeyboardAfterNativeUnmap) on both dismissal and native unmap"
        )
    if system_tray_qml.count("root.keyboardReturnRequested(overflowButton)") != 1:
        failures.append(
            "System tray overflow cancellation must request compositor keyboard-mode restoration for its opener"
        )

    tray_model_closure = (
        "onOverflowCountChanged: {\n"
        "        if (overflowCount === 0 && overflowWindow.visible)\n"
        "            root.dismissOverflow(true)\n"
        "    }"
    )
    if tray_model_closure not in system_tray_qml:
        failures.append(
            "System tray model-driven overflow closure must restore the panel keyboard session"
        )

    if "LinuraPopover {" in system_tray_qml:
        failures.append(
            "System tray overflow must not use an item popup constrained by panel geometry"
        )

    if system_tray_qml.count("event.key === Qt.Key_Menu") != 2:
        failures.append(
            "System tray inline and overflow native menus must both remain keyboard-accessible"
        )
    if system_tray_qml.count("event.key === Qt.Key_F10") != 2:
        failures.append(
            "System tray inline and overflow native menus must both preserve Shift+F10 access"
        )

    secondary_keyboard_paths = (
        (
            "Keys.onReturnPressed: event => {\n"
            "                if ((event.modifiers & Qt.ShiftModifier) !== 0)\n"
            "                    entry.secondaryAction()"
        ),
        (
            "Keys.onEnterPressed: event => {\n"
            "                if ((event.modifiers & Qt.ShiftModifier) !== 0)\n"
            "                    entry.secondaryAction()"
        ),
    )
    for fragment in secondary_keyboard_paths:
        if fragment not in system_tray_qml:
            failures.append(
                "System tray secondary action must be keyboard-accessible from both Return and keypad Enter"
            )

    for fragment in (
        "property int clockPrecision: SystemClock.Minutes",
        "SystemClock {",
        "precision: root.clockPrecision",
        'Qt.formatDateTime(clock.date, "HH:mm")',
        'Qt.formatDateTime(clock.date, "ddd, MMM d")',
        "readonly property real timestampMs: clock.date.getTime()",
    ):
        if fragment not in workstation_status_qml:
            failures.append(f"Workstation status contract missing: {fragment}")

    if "textFormat: Text.PlainText" not in linura_text_qml:
        failures.append(
            "LinuraText must render protocol and first-party strings as plain text by default"
        )
    if system_tray_qml.count("textFormat: Text.PlainText") != 1:
        failures.append(
            "System tray tooltip metadata must render through an explicit plain-text boundary"
        )

    for surface_name, surface_text in (
        ("workstation panel", workstation_panel_qml),
        ("system tray", system_tray_qml),
        ("workstation status", workstation_status_qml),
    ):
        for forbidden in (
            "import Quickshell.Io",
            "Process {",
            "org.linura.Control1",
            "org.linura.Session1",
            "Hyprland.dispatch(",
            "HyprlandIpc.dispatch(",
            "linuractl",
            "wpctl",
            "pactl",
            "systemctl",
            "sudo",
            "pkexec",
        ):
            if forbidden in surface_text:
                failures.append(
                    f"{surface_name} contains forbidden process/authority surface: {forbidden}"
                )

    for overlay_name, overlay_text, viewport_id, minimum_focus_hooks in (
        ("Control Center", panel_qml, "controlViewport", 4),
        ("Quick Settings", quick_settings_qml, "quickViewport", 5),
    ):
        for fragment in (
            "function ensureVisible(item)",
            f"item.mapToItem({viewport_id}.contentItem, 0, 0)",
            f"{viewport_id}.contentY",
            "onActiveFocusChanged: root.ensureVisible(",
        ):
            if fragment not in overlay_text:
                failures.append(
                    f"{overlay_name} must keep keyboard focus visible in bounded-height scrolling"
                )
        if (
            overlay_text.count("onActiveFocusChanged: root.ensureVisible(")
            < minimum_focus_hooks
        ):
            failures.append(
                f"{overlay_name} must scroll every keyboard-focusable bounded control into view"
            )

    for fragment in (
        "readonly property bool compactHeight: root.height < 440",
        "readonly property int compactInset:",
        "Layout.minimumHeight: theme.controlLg * 2",
        "visible: !root.compactHeight",
    ):
        if fragment not in palette_qml:
            failures.append(
                f"Command Palette compact-height result budget drifted: {fragment}"
            )
    if palette_qml.count("visible: !root.compactHeight") < 2:
        failures.append(
            "Command Palette compact height must shed nonessential subtitle/footer copy before collapsing results"
        )

    for overlay_name, overlay_text in (
        ("Control Center", panel_qml),
        ("Quick Settings", quick_settings_qml),
        ("Command Palette", palette_qml),
    ):
        if "property var targetScreen:" not in overlay_text:
            failures.append(f"{overlay_name} must expose an explicit target screen")
        if "screen: root.targetScreen" not in overlay_text:
            failures.append(
                f"{overlay_name} must bind its PanelWindow to the requested screen"
            )
        if "property int topInset: 0" not in overlay_text:
            failures.append(
                f"{overlay_name} must expose the workstation-panel top inset"
            )
        if "top: root.topInset + theme.spacingLg" not in overlay_text:
            failures.append(f"{overlay_name} must render below the workstation panel")

    overlay_screen_binding = "targetScreen: shell.overlayScreen ? shell.overlayScreen : shell.defaultOverlayScreen()"
    if shell_qml.count(overlay_screen_binding) != 3:
        failures.append(
            "Linura Shell must bind Control Center, Quick Settings and Command Palette to one selected overlay screen"
        )
    lifecycle_feedback_screen_binding = (
        "targetScreen: shell.lifecycleFeedbackScreen\n"
        "            ? shell.lifecycleFeedbackScreen\n"
        "            : shell.defaultOverlayScreen()"
    )
    if lifecycle_feedback_screen_binding not in shell_qml:
        failures.append(
            "Lifecycle feedback must remain pinned to its initiating screen"
        )
    if (
        shell_qml.count(
            "onControlCenterRequested: shell.showControlCenterOnScreen(shell.overlayScreen)"
        )
        != 2
    ):
        failures.append(
            "Linura Shell overlay-to-Control-Center navigation must preserve the selected screen"
        )
    if (
        shell_qml.count(
            "onQuickSettingsRequested: shell.showQuickSettingsOnScreen(shell.overlayScreen)"
        )
        != 1
    ):
        failures.append(
            "Linura Shell overlay-to-Quick-Settings navigation must preserve the selected screen"
        )
    for fragment in (
        "property var targetScreen:",
        "screen: root.targetScreen",
    ):
        if fragment not in lifecycle_feedback_qml:
            failures.append(
                f"Lifecycle feedback must follow the selected overlay screen: {fragment}"
            )

    ipc_index = shell_qml.find("IpcHandler {")
    if ipc_index < 0:
        failures.append("Linura Shell root contract missing: IpcHandler {")
    else:
        ipc_delegations = {
            "showControlCenter": "shell.showControlCenterOnScreen(shell.defaultOverlayScreen())",
            "hideControlCenter": "shell.hideControlCenter()",
            "toggleControlCenter": "shell.toggleControlCenter()",
            "showQuickSettings": "shell.showQuickSettingsOnScreen(shell.defaultOverlayScreen())",
            "hideQuickSettings": "shell.hideQuickSettings()",
            "toggleQuickSettings": "shell.toggleQuickSettings()",
            "showCommandPalette": "shell.showCommandPaletteOnScreen(shell.defaultOverlayScreen())",
            "hideCommandPalette": "shell.hideCommandPalette()",
            "toggleCommandPalette": "shell.toggleCommandPalette()",
        }
        for method, delegation in ipc_delegations.items():
            declaration = f"function {method}()"
            if shell_qml.find(declaration, 0, ipc_index) < 0:
                failures.append(
                    f"Linura Shell root must own navigation method before IPC delegation: {declaration}"
                )
            if shell_qml.find(delegation, ipc_index) < 0:
                failures.append(
                    f"Linura Shell IPC must delegate navigation method to ShellRoot: {delegation}"
                )

    transition_start = lifecycle_feedback_qml.find(
        "function transitionIsValid(currentPhase, nextPhase, nextOutcome) {"
    )
    transition_end = lifecycle_feedback_qml.find(
        "\n    function boundedValueIsValid(",
        transition_start,
    )
    expected_transition_lines = (
        "function transitionIsValid(currentPhase, nextPhase, nextOutcome) {",
        'if (currentPhase === "preparing") {',
        'if (nextPhase === "executing")',
        'return nextOutcome === "none"',
        'if (nextPhase === "blocked")',
        'return nextOutcome === "cancelled" || nextOutcome === "precondition-changed"',
        'if (nextPhase === "failed")',
        'return nextOutcome === "precondition-unavailable"',
        '|| nextOutcome === "authority-unavailable"',
        "return false",
        "}",
        'if (currentPhase === "executing") {',
        'if (nextPhase === "verifying")',
        'return nextOutcome === "none"',
        'if (nextPhase === "failed")',
        'return nextOutcome === "authority-unavailable"',
        '|| nextOutcome === "rejected"',
        '|| nextOutcome === "receipt-invalid"',
        "return false",
        "}",
        'if (currentPhase === "verifying") {',
        'if (nextPhase === "verified")',
        'return nextOutcome === "changed" || nextOutcome === "no-change"',
        'if (nextPhase === "blocked")',
        'return nextOutcome === "target-changed"',
        'if (nextPhase === "failed")',
        'return nextOutcome === "verification-mismatch"',
        '|| nextOutcome === "verification-unavailable"',
        "return false",
        "}",
        "return false",
        "}",
    )
    if transition_start < 0 or transition_end < 0:
        failures.append(
            "Lifecycle feedback transition state-machine contract is missing"
        )
    else:
        transition_block = lifecycle_feedback_qml[transition_start:transition_end]
        transition_lines = tuple(
            line.strip() for line in transition_block.splitlines() if line.strip()
        )
        if transition_lines != expected_transition_lines:
            failures.append(
                "Lifecycle feedback transition state-machine contract drifted"
            )

    for fragment in (
        "PanelWindow {",
        "readonly property int availableOverlayHeight:",
        "root.targetScreen.height - root.topInset - theme.spacingLg * 2",
        "implicitHeight: Math.min(520, root.availableOverlayHeight)",
        "Flickable {",
        "contentHeight: controlColumn.implicitHeight + theme.spacingXl * 2",
        "WlrLayershell.keyboardFocus:",
        "controller.beginVolumeDraft()",
        "controller.cancelVolumeDraft()",
        "closeButton.forceActiveFocus(Qt.TabFocusReason)",
        "controller.setVolume(root.draftVolume)",
        "import org.linura.UI 1.0",
        "LinuraSurface {",
        "LinuraText {",
        "LinuraButton {",
        "LinuraSlider {",
        "Accessible.name:",
        "Keys.onLeftPressed:",
        "Keys.onRightPressed:",
        'controller.state === "ready"',
    ):
        if fragment not in panel_qml:
            failures.append(f"Control Center shell panel contract missing: {fragment}")

    if "controller.setActive(opened)" in panel_qml:
        failures.append(
            "Control Center panel must not own shared audio-controller activation"
        )

    for fragment in (
        "PanelWindow {",
        "readonly property int availableOverlayHeight:",
        "root.targetScreen.height - root.topInset - theme.spacingLg * 2",
        "implicitHeight: Math.min(quickColumn.implicitHeight + theme.spacingXl * 2, root.availableOverlayHeight)",
        "Flickable {",
        "contentHeight: quickColumn.implicitHeight + theme.spacingXl * 2",
        'WlrLayershell.namespace: "linura-quick-settings"',
        "required property var controller",
        "controller.beginVolumeDraft()",
        "controller.cancelVolumeDraft()",
        "controller.setVolume(root.draftVolume)",
        "controller.refresh()",
        "enabled: controller.canCommitDraft",
        "closeButton.forceActiveFocus(Qt.TabFocusReason)",
        'controller.muted ? qsTr("Muted") : qsTr("Output active")',
        "signal controlCenterRequested()",
        "import org.linura.UI 1.0",
        "LinuraSurface {",
        "LinuraText {",
        "LinuraButton {",
        "LinuraSlider {",
        "LinuraStatus {",
        "Accessible.name:",
        "Keys.onLeftPressed:",
        "Keys.onRightPressed:",
        'controller.state === "ready"',
    ):
        if fragment not in quick_settings_qml:
            failures.append(f"Quick Settings shell panel contract missing: {fragment}")
    if "controller.setActive(opened)" in quick_settings_qml:
        failures.append(
            "Quick Settings panel must not own shared audio-controller activation"
        )
    if (
        shell_qml.count("active: shell.controlCenterOpen || shell.quickSettingsOpen")
        != 1
    ):
        failures.append(
            "Linura Shell root must exclusively own shared audio-controller activation"
        )

    for fragment in FORBIDDEN_QML:
        if fragment in combined_qml:
            failures.append(
                f"trusted shell QML contains forbidden authority/process/provider surface: {fragment}"
            )

    for fragment in (
        "PanelWindow {",
        'WlrLayershell.namespace: "linura-lifecycle-feedback"',
        "WlrLayershell.keyboardFocus: WlrKeyboardFocus.None",
        "mask: Region {}",
        "anchors { bottom: true; right: true }",
        "margins { bottom: theme.spacingLg; right: theme.spacingLg }",
        "function present(",
        "function eventIsValid(",
        "function transitionIsValid(currentPhase, nextPhase, nextOutcome)",
        "function boundedValueIsValid(",
        "function accessibilityName(",
        "property int presentationGeneration: 0",
        'property string operationKey: ""',
        'property string phase: ""',
        'property string outcome: "none"',
        "property int observedValuePercent: -1",
        "property bool observedValueValid: false",
        "property bool finalOutcome: false",
        'nextOperationKey !== "audio-output-volume"',
        'nextOutcome === "changed" || nextOutcome === "no-change"',
        'nextOutcome === "precondition-changed" || nextOutcome === "target-changed"',
        'return (nextOutcome === "precondition-changed" || nextOutcome === "target-changed")\n                && nextFinalOutcome',
        'nextOutcome === "verification-mismatch"',
        'if (nextOutcome === "verification-mismatch")\n                return nextFinalOutcome',
        "generation > 2147483647",
        "const expectedNextGeneration =",
        'generation !== 1 || nextPhase !== "preparing"',
        "!finalOutcome",
        "generation !== expectedNextGeneration",
        'nextPhase !== "preparing"',
        "!transitionIsValid(phase, nextPhase, nextOutcome)",
        'if (currentPhase === "preparing")',
        'return nextOutcome === "cancelled" || nextOutcome === "precondition-changed"',
        'return nextOutcome === "precondition-unavailable"',
        '|| nextOutcome === "authority-unavailable"',
        'if (currentPhase === "executing")',
        'return nextOutcome === "authority-unavailable"',
        '|| nextOutcome === "rejected"',
        '|| nextOutcome === "receipt-invalid"',
        'if (currentPhase === "verifying")',
        'return nextOutcome === "changed" || nextOutcome === "no-change"',
        'return nextOutcome === "target-changed"',
        'return nextOutcome === "verification-mismatch"',
        '|| nextOutcome === "verification-unavailable"',
        "LinuraSurface {",
        "LinuraStatus {",
        "LinuraText {",
        "Accessible.name: root.accessibilityName()",
        "Accessible.description: root.detail",
        "Accessible.role: Accessible.AlertMessage",
        "Accessible.focusable: false",
        "Accessible.ignored: true",
        "Timer {",
    ):
        if fragment not in lifecycle_feedback_qml:
            failures.append(f"Lifecycle feedback shell contract missing: {fragment}")
    if "anchors { top: true; right: true }" in lifecycle_feedback_qml:
        failures.append(
            "Lifecycle feedback must not compete with top-right Control Center or Quick Settings geometry"
        )

    if "Accessible.role: Accessible.StaticText" in lifecycle_feedback_qml:
        failures.append(
            "Lifecycle feedback must expose a live alert accessibility role, not static text"
        )
    if lifecycle_feedback_qml.count("Accessible.ignored: true") < 4:
        failures.append(
            "Lifecycle feedback visual children must be accessibility-ignored behind the single alert node"
        )

    for fragment in (
        "import Quickshell.Io",
        "Process {",
        "org.linura.Control1",
        "org.linura.Session1",
        "requestId",
        "planId",
        "evidenceId",
        "nextTitle",
        "nextDetail",
        "nextTone",
    ):
        if fragment in lifecycle_feedback_qml:
            failures.append(
                f"Lifecycle feedback presentation contains forbidden authority/identifier surface: {fragment}"
            )

    broker_exempt_qml = application_controller_qml
    ordinary_qml = (
        shell_qml
        + "\n"
        + panel_qml
        + "\n"
        + quick_settings_qml
        + "\n"
        + palette_qml
        + "\n"
        + lifecycle_feedback_qml
        + "\n"
        + workspace_controller_qml
        + "\n"
        + ui_qml
    )
    for fragment in (
        "import Quickshell.Io",
        "Process {",
    ):
        if fragment in ordinary_qml:
            failures.append(
                f"trusted shell QML contains forbidden authority/process/provider surface: {fragment}"
            )
    if (
        "import Quickshell.Io" not in broker_exempt_qml
        or "Process {" not in broker_exempt_qml
    ):
        failures.append(
            "Application launcher controller must exclusively own the bounded Quickshell.Io Process broker"
        )
    for fragment in (
        "PanelWindow {",
        "import org.linura.UI 1.0",
        "readonly property int availableOverlayHeight:",
        "root.targetScreen.height - root.topInset - theme.spacingLg * 2",
        "implicitHeight: Math.min(560, root.availableOverlayHeight)",
        "readonly property bool compactHeight: root.height < 440",
        "readonly property int compactInset: root.compactHeight ? theme.spacingMd : theme.spacing2xl",
        "height: Math.max(0, root.height - compactInset * 2)",
        "anchors.margins: root.compactHeight ? theme.spacingMd : theme.spacingXl",
        "spacing: root.compactHeight ? theme.spacingSm : theme.spacingLg",
        "Layout.fillHeight: true",
        "Layout.minimumHeight: theme.controlLg * 2",
        "Layout.maximumHeight: 280",
        "property var workspaceCatalog:",
        "property var applicationCatalog:",
        "property int sessionGeneration: 0",
        "signal controlCenterRequested()",
        "signal quickSettingsRequested()",
        "signal workspaceRequested(int workspaceId)",
        "signal applicationRequested(string applicationId, int sessionGeneration)",
        'targetId: "navigation:quick-settings"',
        'targetId: "navigation:control-center"',
        "quickSettingsRequested()",
        'targetId: "navigation:workspace:" + workspace.id',
        "workspaceId: workspace.id",
        "if (workspace.focused)",
        'workspace.focused ? qsTr("Current") : qsTr("Enter")',
        "for (let i = 0; i < workspaceCatalog.length; i++)",
        "workspaceRequested(entry.workspaceId)",
        'targetId: "application:desktop-entry:" + application.id',
        "applicationId: application.id",
        "for (let i = 0; i < applicationCatalog.length; i++)",
        "applicationRequested(entry.applicationId, sessionGeneration)",
        "function completeWorkspaceRequest(activated)",
        "function completeApplicationRequest(status, requestGeneration)",
        "if (!opened || requestGeneration !== sessionGeneration)",
        "sessionGeneration++",
        "onWorkspaceCatalogChanged:",
        "onApplicationCatalogChanged:",
        "LinuraTextField {",
        "LinuraActionRow {",
        "Keys.onDownPressed:",
        "Keys.onUpPressed:",
        "Keys.onReturnPressed:",
        "function ensureSelectedResultVisible()",
        "resultList.positionViewAtIndex(root.selectedIndex, ListView.Contain)",
        "currentIndex: root.selectedIndex",
        "function selectedAccessibilityDescription()",
        "accessibleDescription: root.selectedAccessibilityDescription()",
        'WlrLayershell.namespace: "linura-command-palette"',
    ):
        if fragment not in palette_qml:
            failures.append(f"Command palette shell contract missing: {fragment}")

    for fragment in (
        "import Quickshell.Hyprland",
        "Hyprland.",
        ".activate()",
    ):
        if fragment in palette_qml:
            failures.append(
                f"Command palette presentation must not retain Hyprland provider control: {fragment}"
            )

    for fragment in (
        "import Quickshell.Hyprland",
        "Scope {",
        "readonly property var workspaceEntries: buildWorkspaceEntries()",
        "Hyprland.workspaces.values",
        "focused: workspace.focused",
        "function activateWorkspace(workspaceId)",
        "Number.isInteger(workspaceId)",
        "if (workspace.id !== workspaceId)",
        "workspace.activate()",
    ):
        if fragment not in workspace_controller_qml:
            failures.append(
                f"Workspace navigation controller contract missing: {fragment}"
            )

    live_workspace_model = "const workspaces = Hyprland.workspaces.values"
    if workspace_controller_qml.count(live_workspace_model) != 2:
        failures.append(
            "Workspace navigation controller must read the live Hyprland workspace model once for descriptors and once immediately before activation"
        )

    for fragment in (
        "DesktopEntries.",
        ".execute()",
        "execString",
        "workingDirectory",
    ):
        if fragment in palette_qml:
            failures.append(
                f"Command palette presentation must not retain desktop-entry launch/provider material: {fragment}"
            )

    for fragment in (
        "import Quickshell",
        "import Quickshell.Io",
        "Scope {",
        "readonly property var applicationEntries: buildApplicationEntries()",
        "DesktopEntries.applications.values",
        "application.runInTerminal",
        "signal launchCompleted(string status, int requestGeneration)",
        "function launchApplication(applicationId, requestGeneration)",
        "Number.isInteger(requestGeneration)",
        "launchRequestGeneration = requestGeneration",
        "const requestGeneration = root.launchRequestGeneration",
        "applicationId.length > 512",
        '"org.linura.QuickSettings"',
        '"org.linura.QuickSettings.desktop"',
        "if (application.id !== applicationId)",
        'return "terminal-unsupported"',
        "function brokerCommand(application)",
        "const command = application.command",
        'const workingDirectory = application.workingDirectory || ""',
        '"/usr/bin/systemd-run"',
        '"--user"',
        '"--collect"',
        '"--quiet"',
        '"--service-type=exec"',
        '"--property=ExitType=cgroup"',
        '"--slice=app.slice"',
        '"--expand-environment=no"',
        '"--unit=" + nextTransientUnitName()',
        '"--working-directory=" + workingDirectory',
        'broker.push("--")',
        'return "accepted"',
        "Process {",
        "launchBroker.exec(command)",
        'exitCode === 0 ? "launched" : "broker-failed",',
        "requestGeneration",
    ):
        if fragment not in application_controller_qml:
            failures.append(
                f"Application launcher controller contract missing: {fragment}"
            )

    live_application_model = "const applications = DesktopEntries.applications.values"
    if application_controller_qml.count(live_application_model) != 2:
        failures.append(
            "Application launcher controller must read the visible desktop-entry model once for descriptors and once immediately before launch"
        )

    for fragment in (
        "application.execute()",
        "launchBroker.exec({ command: command })",
        "Quickshell.execDetached",
        '["sh", "-c"',
        '["bash", "-c"',
        "pkexec",
        "sudo",
    ):
        if fragment in application_controller_qml:
            failures.append(
                f"Application launcher controller must not bypass the fixed user-systemd broker: {fragment}"
            )

    if application_controller_qml.count('"/usr/bin/systemd-run"') != 1:
        failures.append(
            "Application launcher controller must expose exactly one fixed user-systemd broker executable"
        )
    if application_controller_qml.count('"--property=ExitType=cgroup"') != 1:
        failures.append(
            "Application launcher controller must keep transient GUI applications alive until their cgroup is empty"
        )
    if application_controller_qml.count("application.noDisplay") != 2:
        failures.append(
            "Application launcher controller must filter NoDisplay entries from discovery and recheck visibility before launch"
        )
    if application_controller_qml.count("Process {") != 1:
        failures.append(
            "Application launcher controller must own exactly one bounded systemd-run broker process"
        )

    for source_name, source in (
        ("shell root", shell_qml),
        ("Control Center", panel_qml),
        ("Quick Settings", quick_settings_qml),
        ("command palette", palette_qml),
        ("workspace controller", workspace_controller_qml),
    ):
        for fragment in ("import Quickshell.Io", "Process {"):
            if fragment in source:
                failures.append(
                    f"{source_name} must not own process execution surface: {fragment}"
                )

    raw_palette_control = re.search(
        r"(?m)^\s*(?:Rectangle|Label|Button|Slider|Switch|TextField|AbstractButton|Popup|Dialog)\s*\{",
        palette_qml,
    )
    if raw_palette_control is not None:
        failures.append(
            "Command palette product surface must consume Linura UI primitives instead of raw Qt visual controls"
        )

    root_navigation_scope = shell_qml[:ipc_index] if ipc_index >= 0 else shell_qml
    show_control_center_is_exclusive = re.search(
        r"function\s+showControlCenter\(\)\s*\{"
        r"\s*shell\.quickSettingsOpen\s*=\s*false"
        r"\s*shell\.commandPaletteOpen\s*=\s*false"
        r"\s*shell\.controlCenterOpen\s*=\s*true\s*\}",
        root_navigation_scope,
        re.DOTALL,
    )
    show_quick_settings_is_exclusive = re.search(
        r"function\s+showQuickSettings\(\)\s*\{"
        r"\s*shell\.controlCenterOpen\s*=\s*false"
        r"\s*shell\.commandPaletteOpen\s*=\s*false"
        r"\s*shell\.quickSettingsOpen\s*=\s*true\s*\}",
        root_navigation_scope,
        re.DOTALL,
    )
    show_command_palette_is_exclusive = re.search(
        r"function\s+showCommandPalette\(\)\s*\{"
        r"\s*shell\.controlCenterOpen\s*=\s*false"
        r"\s*shell\.quickSettingsOpen\s*=\s*false"
        r"\s*shell\.commandPaletteOpen\s*=\s*true\s*\}",
        root_navigation_scope,
        re.DOTALL,
    )
    if (
        show_control_center_is_exclusive is None
        or show_quick_settings_is_exclusive is None
        or show_command_palette_is_exclusive is None
    ):
        failures.append(
            "Linura Shell transient surfaces must remain mutually exclusive"
        )

    if "volumeSlider.value =" in panel_qml:
        failures.append(
            "Control Center keyboard handling must preserve the slider value binding"
        )
    raw_quick_settings_control = re.search(
        r"(?m)^\s*(?:Rectangle|Label|Button|Slider|Switch|TextField|AbstractButton|Popup|Dialog)\s*\{",
        quick_settings_qml,
    )
    if raw_quick_settings_control is not None:
        failures.append(
            "Quick Settings product surface must consume Linura UI primitives instead of raw Qt visual controls"
        )

    raw_visual_control = re.search(
        r"(?m)^\s*(?:Rectangle|Label|Button|Slider|Switch|TextField|AbstractButton|Popup|Dialog)\s*\{",
        panel_qml,
    )
    if raw_visual_control is not None:
        failures.append(
            "Control Center product surface must consume Linura UI primitives instead of raw Qt visual controls"
        )

    ui_requirements = {
        "apps/linura-shell/ui/LinuraSurface.qml": (
            "property string level:",
            "property color outlineColor:",
            "theme.surfaceElevated",
        ),
        "apps/linura-shell/ui/LinuraText.qml": (
            'property string role: "body"',
            "theme.typeCaption",
            "theme.typeDisplay",
        ),
        "apps/linura-shell/ui/LinuraButton.qml": (
            "activeFocusOnTab: true",
            "font.pixelSize: theme.typeBody",
            "theme.focusBorderWidth",
            "theme.highlightedText",
        ),
        "apps/linura-shell/ui/LinuraSlider.qml": (
            "activeFocusOnTab: true",
            "control.visualPosition",
            "theme.focusBorderWidth",
        ),
        "apps/linura-shell/ui/LinuraIconButton.qml": (
            "required property string accessibleName",
            "activeFocusOnTab: true",
            "Accessible.name: accessibleName",
            "Accessible.role: Accessible.Button",
            "ToolTip.visible:",
        ),
        "apps/linura-shell/ui/LinuraSwitch.qml": (
            "activeFocusOnTab: true",
            "control.visualPosition",
            "Accessible.role: Accessible.CheckBox",
        ),
        "apps/linura-shell/ui/LinuraTextField.qml": (
            "property string accessibleDescription:",
            "selectByMouse: true",
            "selectionColor: theme.accent",
            "Accessible.description: invalid ? errorText : accessibleDescription",
            "Accessible.role: Accessible.EditableText",
        ),
        "apps/linura-shell/ui/LinuraActionRow.qml": (
            "AbstractButton {",
            "LinuraText {",
            "Accessible.role: Accessible.Button",
            "Accessible.selectable: true",
            "Accessible.selected: control.selected",
        ),
        "apps/linura-shell/ui/LinuraCard.qml": (
            'property string tone: "neutral"',
            "outlineColor:",
        ),
        "apps/linura-shell/ui/LinuraStatus.qml": (
            'property string tone: "neutral"',
            "Accessible.role: Accessible.StaticText",
        ),
        "apps/linura-shell/ui/LinuraDivider.qml": (
            "property bool vertical: false",
            "theme.borderWidth",
        ),
        "apps/linura-shell/ui/LinuraPopover.qml": (
            "Popup {",
            "Popup.CloseOnEscape | Popup.CloseOnPressOutside",
            'level: "elevated"',
        ),
        "apps/linura-shell/ui/LinuraDialog.qml": (
            "signal accepted()",
            "signal rejected()",
            "property bool decisionEmitted: false",
            "onAboutToShow: decisionEmitted = false",
            "onClosed:",
            "if (!decisionEmitted)",
            "modal: true",
            "Popup.CloseOnEscape",
        ),
    }
    for relative, fragments in ui_requirements.items():
        ui_source = (root / relative).read_text(encoding="utf-8")
        for fragment in fragments:
            if fragment not in ui_source:
                failures.append(
                    f"Linura UI SDK component {relative} missing contract: {fragment}"
                )

    manifest = json.loads(
        (root / "apps/linura-shell/plugins/control-center/manifest.json").read_text(
            encoding="utf-8"
        )
    )
    if manifest.get("schema_version") != 1:
        failures.append("Control Center shell manifest schema_version must be 1")
    if manifest.get("id") != "linura.control-center":
        failures.append("Control Center shell manifest id must be canonical")
    if manifest.get("kind") != "panel":
        failures.append("Control Center shell manifest kind must be panel")
    if manifest.get("entry_point") != "ControlCenterPanel.qml":
        failures.append("Control Center shell manifest entry_point must be canonical")
    if manifest.get("trust") != "first-party":
        failures.append("Control Center shell manifest must remain first-party")
    if manifest.get("authority") != "none":
        failures.append("Control Center shell manifest must carry no authority")
    if "capabilities" in manifest:
        failures.append(
            "Control Center shell manifest must not become a capability grant"
        )
    expected_protocols = {
        "org.linura.Control1.Observe",
        "org.linura.Session1.SetAudioOutputVolume",
    }
    protocols = manifest.get("protocol_requirements")
    if not isinstance(protocols, list) or set(protocols) != expected_protocols:
        failures.append("Control Center shell manifest protocol requirements drifted")

    quick_settings_manifest = json.loads(
        (root / "apps/linura-shell/plugins/quick-settings/manifest.json").read_text(
            encoding="utf-8"
        )
    )
    expected_quick_settings_manifest = {
        "schema_version": 1,
        "id": "linura.quick-settings",
        "name": "Linura Quick Settings",
        "kind": "panel",
        "entry_point": "QuickSettingsPanel.qml",
        "trust": "first-party",
        "authority": "none",
        "interaction_scope": "bounded-authoritative-session-control",
        "registered_operations": [
            "operation:audio.output.set-session-volume",
        ],
        "protocol_requirements": [
            "org.linura.Control1.Observe",
            "org.linura.Session1.SetAudioOutputVolume",
        ],
    }
    if quick_settings_manifest != expected_quick_settings_manifest:
        failures.append(
            "Quick Settings manifest must remain exact, first-party, authority-free and bound to the registered session-volume operation"
        )
    if "capabilities" in quick_settings_manifest:
        failures.append("Quick Settings manifest must not become a capability grant")

    for name, expected in (
        (
            "session",
            {
                "schema_version": 1,
                "id": "linura.session",
                "name": "Linura Session Controls",
                "kind": "panel",
                "entry_point": "SessionControls.qml",
                "trust": "first-party",
                "authority": "none",
                "interaction_scope": "bounded-managed-own-session-client",
                "registered_operations": ["operation:session.lock.set-secure"],
                "local_operations": ["operation:session.protective-lock.configure"],
                "protocol_requirements": [
                    "org.linura.Authority1.GetOwnNativeSleepGateStatus",
                    "org.linura.Authority1.GetOwnNativeIdleStatus",
                    "org.linura.Authority1.GetOwnIdleAdvisoryPreference",
                    "org.linura.Authority1.SetOwnIdleAdvisoryPreference",
                    "org.linura.Authority1.GetOwnDisplaySnapshot",
                    "org.linura.Authority1.GetDisplayLayoutStatus",
                    "org.linura.Authority1.GetOwnSessionLock",
                    "org.linura.Authority1.ConvergeSessionLock",
                    "org.linura.Authority1.RecoverSessionLock",
                    "org.linura.Authority1.ConfigureProtectiveLock",
                    "org.linura.Authority1.GetProtectiveLockSettingRequestStatus",
                ],
            },
        ),
        (
            "power",
            {
                "schema_version": 1,
                "id": "linura.power",
                "name": "Linura Power Controls",
                "kind": "panel",
                "entry_point": "PowerControls.qml",
                "trust": "first-party",
                "authority": "none",
                "interaction_scope": "bounded-managed-own-session-client",
                "registered_operations": [
                    "operation:session.suspend",
                    "operation:session.logout",
                    "operation:session.reboot",
                    "operation:session.power-off",
                ],
                "protocol_requirements": [
                    "org.linura.Authority1.GetOwnSessionLock",
                    "org.linura.Authority1.ConvergeSessionLock",
                    "org.linura.Authority1.GetOwnSessionTransition",
                    "org.linura.Authority1.ConvergeSessionTransition",
                    "org.linura.Authority1.RecoverSessionTransition",
                ],
            },
        ),
    ):
        manifest_path = root / f"apps/linura-shell/plugins/{name}/manifest.json"
        if json.loads(manifest_path.read_text(encoding="utf-8")) != expected:
            failures.append(
                f"Linura {name} plugin manifest must remain exact, "
                "first-party and authority-free"
            )

    session_qml = (
        root / "apps/linura-shell/plugins/session/SessionControls.qml"
    ).read_text(encoding="utf-8")
    power_qml = (root / "apps/linura-shell/plugins/power/PowerControls.qml").read_text(
        encoding="utf-8"
    )
    for source, expected in (
        (panel_qml, 'import "../session" as Session'),
        (quick_settings_qml, 'import "../session" as Session'),
        (quick_settings_qml, "Session.SessionControls {"),
        (session_qml, 'import "../power" as Power'),
        (session_qml, "Power.PowerControls {"),
    ):
        if expected not in source:
            failures.append(
                f"packaged session/power QML relative import missing: {expected}"
            )
    for name, source in (
        ("session", session_qml),
        ("power", power_qml),
        ("displays", displays),
    ):
        if any(
            marker in source
            for marker in (
                "import Quickshell.Io",
                "Process {",
                "Qt.createQmlObject(",
                "Qt.createComponent(",
            )
        ):
            failures.append(
                f"first-party {name} plugin must not acquire process or dynamic-code authority"
            )

    lifecycle_manifest = json.loads(
        (root / "apps/linura-shell/plugins/notifications-osd/manifest.json").read_text(
            encoding="utf-8"
        )
    )
    expected_lifecycle_manifest = {
        "schema_version": 1,
        "id": "linura.notifications-osd",
        "name": "Linura Lifecycle Feedback",
        "kind": "overlay",
        "entry_point": "LifecycleFeedback.qml",
        "trust": "first-party",
        "authority": "none",
        "interaction_scope": "lifecycle-feedback-presentation",
        "event_source": "typed-shell-feedback-envelope",
        "payload_policy": "fixed-operation-phase-outcome-plus-authoritative-bounded-value",
        "supported_feedback_operations": [
            "audio-output-volume",
        ],
        "correlation": "ephemeral-local-generation",
        "protocol_requirements": [],
    }
    if lifecycle_manifest != expected_lifecycle_manifest:
        failures.append(
            "Lifecycle feedback manifest must remain exact, first-party, presentation-only and authority-free"
        )
    if "capabilities" in lifecycle_manifest:
        failures.append(
            "Lifecycle feedback manifest must not become a capability grant"
        )

    palette_manifest = json.loads(
        (root / "apps/linura-shell/plugins/command-palette/manifest.json").read_text(
            encoding="utf-8"
        )
    )
    expected_palette_manifest = {
        "schema_version": 1,
        "id": "linura.command-palette",
        "name": "Linura Command Palette",
        "kind": "overlay",
        "entry_point": "CommandPalette.qml",
        "trust": "first-party",
        "authority": "none",
        "interaction_scope": "experience-navigation-and-application-launcher",
        "navigation_targets": [
            "navigation:quick-settings",
            "navigation:control-center",
            "navigation:workspace",
        ],
        "navigation_sources": ["hyprland.workspaces"],
        "application_targets": ["application:desktop-entry"],
        "application_sources": ["xdg.desktop-entries"],
        "protocol_requirements": [],
    }
    if palette_manifest != expected_palette_manifest:
        failures.append(
            "Command palette manifest must remain exact, first-party, bounded-navigation/application and authority-free"
        )
    if "capabilities" in palette_manifest:
        failures.append("Command palette manifest must not become a capability grant")

    bridge_header = (
        root / "apps/linura-shell/bridge/audio_session_controller.h"
    ).read_text(encoding="utf-8")
    bridge_source = (
        root / "apps/linura-shell/bridge/audio_session_controller.cpp"
    ).read_text(encoding="utf-8")
    bridge = bridge_header + "\n" + bridge_source
    for fragment in REQUIRED_BRIDGE:
        if fragment not in bridge:
            failures.append(
                f"Linura Shell bridge authority contract missing: {fragment}"
            )
    for fragment in FORBIDDEN_BRIDGE:
        if fragment in bridge:
            failures.append(
                f"Linura Shell bridge contains forbidden authority/process surface: {fragment}"
            )
    if bridge.count("generation != observationGeneration_") != 1:
        failures.append(
            "Linura Shell bridge must discard superseded observations exactly once"
        )
    if bridge.count("samePrecondition(pending_->displayed, snapshot)") != 1:
        failures.append("Linura Shell bridge must retain one pre-dispatch state check")
    if bridge.count("sameIdentity(pending.displayed, snapshot)") != 1:
        failures.append(
            "Linura Shell bridge must retain one post-effect identity check"
        )
    if bridge.count("observe(ObservePurpose::PostApply)") != 1:
        failures.append(
            "Linura Shell bridge must independently re-observe after receipt"
        )
    if bridge.count("isServiceUnavailableError(reply.errorName())") != 2:
        failures.append(
            "Linura Shell bridge must classify Control1 and Session1 service disappearance"
        )
    if "refreshTimer_" in bridge:
        failures.append(
            "Linura Shell bridge must not poll while audio controls are inactive"
        )
    if bridge.count('QStringLiteral("org.freedesktop.DBus.Error.NoReply")') != 1:
        failures.append(
            "Linura Shell bridge must classify D-Bus NoReply as service unavailable"
        )
    if "retryTimer_.start(delay)" not in bridge or "kRetryMaximumMs" not in bridge:
        failures.append(
            "Linura Shell bridge must retain active-only bounded observation recovery"
        )
    close_inactive_contract = re.search(
        r"if \(!active_\) \{.*?setState\(\s*"
        r'QStringLiteral\("inactive"\),\s*'
        r'QStringLiteral\("Audio controls are inactive\."\)\s*\);'
        r".*?return;\s*\}",
        bridge_source,
        re.DOTALL,
    )
    if close_inactive_contract is None:
        failures.append(
            "Linura Shell bridge must reset canceled audio observations to inactive"
        )
    if bridge.count("pending_->dispatched = true;") != 1:
        failures.append(
            "Linura Shell bridge must distinguish pre-dispatch from dispatched effects"
        )
    verified_feedback_calls = list(
        re.finditer(
            r"publishLifecycleFeedback\(\s*[^,]+,\s*FeedbackPhase::Verified,",
            bridge_source,
        )
    )
    verified_feedback = (
        verified_feedback_calls[0].start() if len(verified_feedback_calls) == 1 else -1
    )
    post_identity = bridge_source.find("sameIdentity(pending.displayed, snapshot)")
    post_value = bridge_source.find("snapshot.volumePercent != pending.requestedVolume")
    if verified_feedback < 0 or not (
        post_identity >= 0
        and post_value >= 0
        and verified_feedback > post_value > post_identity
    ):
        failures.append(
            "Linura Shell verified lifecycle feedback must occur only after independent post-effect identity and value verification"
        )
    if len(verified_feedback_calls) != 1:
        failures.append(
            "Linura Shell must emit exactly one verified final lifecycle presentation path"
        )
    signal_block = re.search(
        r"void lifecycleFeedback\(.*?\);",
        bridge_header,
        re.DOTALL,
    )
    if signal_block is None:
        failures.append("Linura Shell bridge lifecycle feedback signal is missing")
    elif any(
        token in signal_block.group(0)
        for token in ("requestId", "planId", "evidenceId", "tone", "title", "detail")
    ):
        failures.append(
            "Linura Shell lifecycle feedback signal must not expose authority/evidence identifiers or free-form presentation copy"
        )
    for fragment in (
        'constexpr auto kAudioFeedbackOperation = "audio-output-volume";',
        "enum class FeedbackPhase",
        "enum class FeedbackOutcome",
        "qint32 presentationGeneration = 0;",
        "qint32 presentationGeneration_ = 0;",
        "FeedbackOutcome::PreconditionChanged",
        "FeedbackOutcome::TargetChanged",
        "FeedbackOutcome::VerificationMismatch",
        "FeedbackOutcome::VerificationUnavailable",
        "FeedbackOutcome::ReceiptInvalid",
        "presentationVolumePercent(int volumePercent)",
        "presentationVolumePercent(snapshot.volumePercent)",
    ):
        if fragment not in bridge:
            failures.append(
                f"Linura Shell typed lifecycle feedback contract missing: {fragment}"
            )

    if "std::min(snapshot.volumePercent, 100)" in bridge_source:
        failures.append(
            "Linura Shell lifecycle feedback must never clip authoritative amplified volume into the presentation range"
        )
    if bridge_source.count("presentationVolumePercent(snapshot.volumePercent)") != 3:
        failures.append(
            "Linura Shell lifecycle feedback must omit rather than clip out-of-envelope authoritative volume"
        )

    cmake = (root / "apps/linura-shell/bridge/CMakeLists.txt").read_text(
        encoding="utf-8"
    )
    ui_cmake = (root / "apps/linura-shell/ui/CMakeLists.txt").read_text(
        encoding="utf-8"
    )
    for fragment in (
        "find_package(Qt6 6.4 REQUIRED COMPONENTS Core Qml Quick QuickControls2)",
        "qt_add_library(linura-ui SHARED)",
        "qt_add_qml_module(linura-ui",
        "URI org.linura.UI",
        "VERSION 1.0",
        "PLUGIN_TARGET linura-uiplugin",
        "Qt6::QuickControls2",
        'set(LINURA_UI_QML_INSTALL_DIR "lib/qt6/qml/org/linura/UI")',
        "set_target_properties(linura-uiplugin PROPERTIES",
        'INSTALL_RPATH "$ORIGIN"',
        "TARGETS linura-ui linura-uiplugin",
        'LIBRARY DESTINATION "${LINURA_UI_QML_INSTALL_DIR}"',
        'RUNTIME DESTINATION "${LINURA_UI_QML_INSTALL_DIR}"',
        'ARCHIVE DESTINATION "${LINURA_UI_QML_INSTALL_DIR}"',
    ):
        if fragment not in ui_cmake:
            failures.append(f"Linura UI SDK CMake contract missing: {fragment}")

    for fragment in (
        "find_package(Qt6 6.4 REQUIRED COMPONENTS Core DBus Qml)",
        "qt_add_library(linura-shell-bridge SHARED)",
        "qt_add_qml_module(linura-shell-bridge",
        "URI org.linura.ShellBridge",
        "PLUGIN_TARGET linura-shell-bridgeplugin",
        "Qt6::DBus",
        "Qt6::Qml",
        'set(LINURA_SHELL_BRIDGE_QML_INSTALL_DIR "lib/qt6/qml/org/linura/ShellBridge")',
        "set_target_properties(linura-shell-bridgeplugin PROPERTIES",
        'INSTALL_RPATH "$ORIGIN"',
        "TARGETS linura-shell-bridge linura-shell-bridgeplugin",
        'LIBRARY DESTINATION "${LINURA_SHELL_BRIDGE_QML_INSTALL_DIR}"',
        'RUNTIME DESTINATION "${LINURA_SHELL_BRIDGE_QML_INSTALL_DIR}"',
        'ARCHIVE DESTINATION "${LINURA_SHELL_BRIDGE_QML_INSTALL_DIR}"',
        "add_test(NAME session-client-receipt COMMAND linura-session-client-tests)",
        "add_test(NAME session-client-tracking COMMAND linura-session-tracking-tests)",
        "add_test(NAME session-client-surface COMMAND linura-session-surface-tests",
    ):
        if fragment not in cmake:
            failures.append(f"Linura Shell bridge CMake contract missing: {fragment}")

    tokens = json.loads((root / "design/tokens.json").read_text(encoding="utf-8"))
    theme = (root / "apps/linura-shell/ui/LinuraTheme.qml").read_text(encoding="utf-8")
    token_bindings = {
        "spacing": {
            "xs": "spacingXs",
            "sm": "spacingSm",
            "md": "spacingMd",
            "lg": "spacingLg",
            "xl": "spacingXl",
            "2xl": "spacing2xl",
        },
        "radius": {
            "sm": "radiusSm",
            "md": "radiusMd",
            "lg": "radiusLg",
            "xl": "radiusXl",
        },
        "typography": {
            "caption": "typeCaption",
            "body": "typeBody",
            "title": "typeTitle",
            "display": "typeDisplay",
        },
        "motion_ms": {
            "fast": "motionFast",
            "normal": "motionNormal",
            "slow": "motionSlow",
        },
        "control_size": {
            "sm": "controlSm",
            "md": "controlMd",
            "lg": "controlLg",
        },
        "icon_size": {
            "sm": "iconSm",
            "md": "iconMd",
            "lg": "iconLg",
        },
        "border_width": {
            "default": "borderWidth",
            "focus": "focusBorderWidth",
        },
    }
    for group, names in token_bindings.items():
        values = tokens.get(group)
        if not isinstance(values, dict):
            failures.append(f"design token group {group} is missing")
            continue
        for token_name, qml_name in names.items():
            value = values.get(token_name)
            marker = f"readonly property int {qml_name}: {value}"
            if marker not in theme:
                failures.append(
                    f"Linura Shell theme drifted from design token {group}.{token_name}"
                )
    for fragment in (
        "readonly property SystemPalette systemPalette: SystemPalette",
        "systemPalette.window",
        "systemPalette.base",
        "systemPalette.highlight",
    ):
        if fragment not in theme:
            failures.append(f"Linura Shell system-palette contract missing: {fragment}")

    packages = {
        line.strip()
        for line in (root / "packaging/arch/archiso/packages.linura")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    if "quickshell" not in packages:
        failures.append("Arch workstation package contract must include quickshell")

    hyprland_profile = (
        root / "packaging/arch/archiso/airootfs/etc/skel/.config/hypr/hyprland.lua"
    ).read_text(encoding="utf-8")
    for fragment in (
        'require("/usr/share/hypr/hyprland")',
        'hl.bind("SUPER + CTRL + P", hl.dsp.global("linura:workstationPanel"))',
        'hl.bind("SUPER + CTRL + S", hl.dsp.global("linura:quickSettings"))',
        'hl.bind("SUPER + SPACE", hl.dsp.global("linura:commandPalette"))',
    ):
        if hyprland_profile.count(fragment) != 1:
            failures.append(
                f"Arch workstation Hyprland profile shortcut contract missing or duplicated: {fragment}"
            )
    for forbidden in (
        "hl.dsp.exec_cmd(",
        "os.execute(",
        "io.popen(",
        "loadfile(",
        "dofile(",
    ):
        if forbidden in hyprland_profile:
            failures.append(
                f"Arch workstation Hyprland shortcut profile must not introduce process/code execution: {forbidden}"
            )

    service = (root / "packaging/systemd/user/linura-shell.service").read_text(
        encoding="utf-8"
    )
    for fragment in (
        "ExecStart=/usr/bin/quickshell -n -p /usr/share/linura/shell",
        "After=graphical-session.target linurad.service",
        "Wants=linurad.service",
        "BindsTo=graphical-session.target",
        "PartOf=graphical-session.target",
        "WantedBy=graphical-session.target",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "StateDirectory=linura-shell",
        "StateDirectoryMode=0700",
        "RestrictAddressFamilies=AF_UNIX",
    ):
        if fragment not in service:
            failures.append(f"Linura Shell user-service contract missing: {fragment}")
    for setting in ("ProtectSystem", "StateDirectory", "StateDirectoryMode"):
        lines = [
            line for line in service.splitlines() if line.startswith(f"{setting}=")
        ]
        expected = {
            "ProtectSystem": "ProtectSystem=strict",
            "StateDirectory": "StateDirectory=linura-shell",
            "StateDirectoryMode": "StateDirectoryMode=0700",
        }[setting]
        if lines != [expected]:
            failures.append(
                f"Linura Shell service must preserve exact {setting} boundary"
            )
    if any(
        line.startswith(("ReadWritePaths=", "Environment=STATE_DIRECTORY="))
        for line in service.splitlines()
    ):
        failures.append(
            "Linura Shell service may not widen or forge its state boundary"
        )
    for fragment in ("/bin/sh", "/bin/bash", "sudo", "pkexec"):
        if fragment in service:
            failures.append(
                f"Linura Shell service contains forbidden surface: {fragment}"
            )

    launcher = (root / "apps/linura-shell/org.linura.ControlCenter.desktop").read_text(
        encoding="utf-8"
    )
    for fragment in (
        "[Desktop Entry]",
        "Name=Linura Control Center",
        "Exec=/usr/bin/qs -p /usr/share/linura/shell ipc call -- linura.shell toggleControlCenter",
        "Terminal=false",
    ):
        if fragment not in launcher:
            failures.append(
                f"Control Center packaged launcher contract missing: {fragment}"
            )

    quick_settings_launcher = (
        root / "apps/linura-shell/org.linura.QuickSettings.desktop"
    ).read_text(encoding="utf-8")
    for fragment in (
        "[Desktop Entry]",
        "Name=Linura Quick Settings",
        "Exec=/usr/bin/qs -p /usr/share/linura/shell ipc call -- linura.shell toggleQuickSettings",
        "Terminal=false",
    ):
        if fragment not in quick_settings_launcher:
            failures.append(
                f"Quick Settings packaged launcher contract missing: {fragment}"
            )

    palette_launcher = (
        root / "apps/linura-shell/org.linura.CommandPalette.desktop"
    ).read_text(encoding="utf-8")
    for fragment in (
        "[Desktop Entry]",
        "Name=Linura Command Palette",
        "Exec=/usr/bin/qs -p /usr/share/linura/shell ipc call -- linura.shell toggleCommandPalette",
        "Terminal=false",
    ):
        if fragment not in palette_launcher:
            failures.append(
                f"Command palette packaged launcher contract missing: {fragment}"
            )

    image = (root / "tools/image.py").read_text(encoding="utf-8")
    try:
        image_tree = ast.parse(image, filename="tools/image.py")
    except SyntaxError as error:
        failures.append(
            f"Arch image shell integration invalid Python syntax: {error.msg}"
        )
    else:
        assignments = [
            node
            for node in image_tree.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "RUNTIME_ASSETS"
                for target in node.targets
            )
        ]
        runtime_assets: dict[str, str] = {}
        runtime_asset_expression: ast.Dict | None = None
        if len(assignments) == 1 and len(assignments[0].targets) == 1:
            expression = assignments[0].value
            if isinstance(expression, ast.Dict):
                runtime_asset_expression = expression
        valid_assets = runtime_asset_expression is not None
        if runtime_asset_expression is not None:
            for source, destination in zip(
                runtime_asset_expression.keys, runtime_asset_expression.values
            ):
                if not (
                    isinstance(source, ast.BinOp)
                    and isinstance(source.op, ast.Div)
                    and isinstance(source.left, ast.Name)
                    and source.left.id == "ROOT"
                    and isinstance(source.right, ast.Constant)
                    and isinstance(source.right.value, str)
                    and isinstance(destination, ast.Constant)
                    and isinstance(destination.value, str)
                    and source.right.value not in runtime_assets
                ):
                    valid_assets = False
                    break
                runtime_assets[source.right.value] = destination.value
        if not valid_assets:
            failures.append(
                "Arch image shell integration invalid RUNTIME_ASSETS mapping"
            )
        for source, destination in REQUIRED_IMAGE_ASSETS.items():
            if runtime_assets.get(source) != destination:
                failures.append(
                    f"Arch image shell integration missing: ROOT / {source!r} -> {destination!r}"
                )

        canonical_image = ast.unparse(image_tree)
        for fragment in REQUIRED_IMAGE:
            if fragment.replace('"', "'") not in canonical_image:
                failures.append(f"Arch image shell integration missing: {fragment}")

    ci = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    # Scope package assertions to the actual pinned acquisition step, never
    # treat a commented package or a different workflow step as installation.
    apt_boundary = "      - name: Install Linura Shell bridge build dependencies\n"
    apt_steps = ci.split(apt_boundary)
    apt_install = apt_steps[1].split("\n      - ", 1)[0] if len(apt_steps) == 2 else ""
    if (
        "uses: ./.github/actions/ubuntu-apt-input-cache" not in apt_install
        or "namespace: canonical-ci-shell" not in apt_install
        or "          packages: |\n" not in apt_install
    ):
        failures.append("Linura Shell CI pinned APT acquisition step missing")
    for package in REQUIRED_CI_PACKAGES:
        if f"            {package}\n" not in apt_install + "\n":
            failures.append(
                f"Linura Shell CI pinned APT prerequisite missing: {package}"
            )

    # Other native CTest invocations must not masquerade as execution of the
    # shipped ShellBridge's receipt, request-tracking and QML-surface tests.
    # Canonical CI's independently pinned executable recipe covers this exact
    # source-build step; scope the shell contract to that step alone.
    boundary = "      - name: Build and install Linura Shell QML modules\n"
    steps = ci.split(boundary)
    shell_build = steps[1].split("\n      - ", 1)[0] if len(steps) == 2 else ""
    for fragment in REQUIRED_CI[2:]:
        if fragment not in shell_build:
            failures.append(f"Linura Shell CI contract missing: {fragment}")

    readme = (root / "apps/linura-shell/README.md").read_text(encoding="utf-8")
    for fragment in (
        "one supervised, long-lived Quickshell process",
        "presentation and interaction infrastructure, not an authority plane",
        "arbitrary user QML is **not** loaded",
        "qs -p /usr/share/linura/shell ipc call -- linura.shell toggleControlCenter",
        "stops future freshness/retry observation work",
        "Linura QML UI SDK",
        "org.linura.UI 1.0",
        "navigation-only command palette",
        "linura:commandPalette",
        "Super+Ctrl+P",
        "Super+Ctrl+S",
        "Super+Space",
        "toggleQuickSettings",
        "Quick Settings",
        "Lifecycle notifications and OSD are presentation-only consumers",
        "does **not** introduce or claim a generic Control lifecycle event stream",
        "final verified success is accepted only after the producer's independent post-effect observation",
        "active only while Control Center or Quick Settings is open",
        "toggleCommandPalette",
        "HYPRLAND_NO_SD_TARGET",
        "does **not** promote",
    ):
        if fragment not in readme:
            failures.append(
                f"Linura Shell authority/support documentation missing: {fragment}"
            )

    ui_readme = (root / "apps/linura-shell/ui/README.md").read_text(encoding="utf-8")
    for fragment in (
        "first-party visual component layer",
        "org.linura.UI 1.0",
        "presentation only",
        "not yet a stable third-party API",
    ):
        if fragment not in ui_readme:
            failures.append(f"Linura UI SDK documentation missing: {fragment}")

    design_system = (root / "docs/design-system.md").read_text(encoding="utf-8")
    for fragment in (
        "Linura QML UI Component SDK",
        "Qt Quick Controls are implementation infrastructure",
        "LinuraSurface",
        "LinuraButton",
        "LinuraSlider",
        "not yet a stable third-party API",
    ):
        if fragment not in design_system:
            failures.append(f"Linura design-system documentation missing: {fragment}")

    qualification = (root / "docs/qualification/v0.10.0.md").read_text(encoding="utf-8")
    for fragment in (
        "hyprland-session.target",
        "graphical-session.target",
        "linura-shell.service",
        "BindsTo",
        "HYPRLAND_NO_SD_TARGET",
    ):
        if fragment not in qualification:
            failures.append(
                f"v0.10 workstation session qualification missing: {fragment}"
            )

    architecture = (root / "docs/architecture.md").read_text(encoding="utf-8")
    for fragment in (
        "linura-shell",
        "integrated Experimental in v0.10",
        "Linura QML UI Component SDK",
        "Qt Quick/QML presentation",
    ):
        if fragment not in architecture:
            failures.append(f"Linura architecture documentation missing: {fragment}")

    return failures


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) == 2 else ROOT
    if len(sys.argv) > 2:
        print("usage: check_linura_shell.py [root]", file=sys.stderr)
        return 2
    failures = validate(root)
    if failures:
        for failure in failures:
            print(f"Linura Shell contract failed: {failure}", file=sys.stderr)
        return 1
    print("Linura Shell contract passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
