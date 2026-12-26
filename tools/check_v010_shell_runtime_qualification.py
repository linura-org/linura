#!/usr/bin/env python3
from __future__ import annotations

from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tomllib
from urllib.parse import urlparse

from qualification_base_image import ARCH_DIGEST, ARCH_TRANSPORT
from workstation_acceptance import validate_contract as validate_acceptance_contract

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = "contracts/v010-shell-runtime-qualification.toml"
SUBSTRATE_CONTRACT = "contracts/v010-shell-runtime-substrate.toml"
ACCEPTANCE_CONTRACT = "contracts/v010-workstation-acceptance.toml"
WORKFLOW = ".github/workflows/v010-shell-runtime-qualification.yml"
PARENT_WORKFLOW = ".github/workflows/v010-qualification.yml"

EXPECTED_COMPONENTS = [
    "systemd-user",
    "wayland",
    "seatd-libseat",
    "drm",
    "hyprland",
    "quickshell",
    "qt6",
    "xdg-desktop-entries",
    "pipewire",
    "wireplumber",
    "linurad",
    "session1",
    "sqlite-transient-audit",
    "quick-settings",
    "notifications-osd",
    "workstation-panel",
    "wayland-session-recorder",
]

EXPECTED_RUNTIME_PACKAGES = [
    "base-devel",
    "cmake",
    "ninja",
    "pkgconf",
    "dbus",
    "seatd",
    "hyprland",
    "quickshell",
    "qt6-base",
    "qt6-declarative",
    "qt6-wayland",
    "mesa",
    "vulkan-swrast",
    "pipewire",
    "pipewire-audio",
    "wireplumber",
    "networkmanager",
    "sqlite",
    "ffmpeg",
    "wf-recorder",
    "wayland",
    "wayland-protocols",
    "polkit",
    "udisks2",
    "at-spi2-core",
    "libcap",
    "libxkbcommon",
    "libx11",
    "fontconfig",
    "ttf-dejavu",
]

EXPECTED_CASES = [
    "seat-drm-readiness",
    "headless-hyprland-runtime",
    "visible-application-discovery",
    "nodisplay-filtering",
    "terminal-entry-rejection",
    "exact-id-reresolution",
    "bounded-systemd-run-dispatch",
    "app-slice-isolation",
    "shell-service-restart-survival",
    "forking-application-cgroup-lifetime",
    "palette-session-generation-isolation",
    "quick-settings-authoritative-observation",
    "quick-settings-session1-volume-effect",
    "quick-settings-durable-audit-lineage",
    "quick-settings-precondition-drift-rejection",
    "quick-settings-service-loss-fail-closed",
    "quick-settings-restart-recovery",
    "lifecycle-feedback-verified-success",
    "lifecycle-feedback-precondition-drift-no-success",
    "workstation-panel-entrypoints",
    "workstation-visual-recording",
]

RUNTIME_FILES = (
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
    "tools/workstation_acceptance.py",
    "tools/development_workspace.py",
    "tools/development_storage.py",
    "scripts/prepare_qualification_storage.sh",
    "tools/codex/doctor.py",
    "tools/workstation_capture_lock.py",
    "tools/workstation_q11_runner.py",
    "contracts/v010-workstation-acceptance.toml",
    "schemas/v010-maintained-workstation-fixture.v1.schema.json",
    "qualification/v010/shell-runtime/prepare-substrate.sh",
    "qualification/v010/shell-runtime/verify-substrate.py",
    "qualification/v010/shell-runtime/fixtures/linger-app",
    "qualification/v010/shell-runtime/fixtures/forking-app",
    "qualification/v010/shell-runtime/fixtures/linura-shell-qualification.service",
    "qualification/v010/shell-runtime/fixtures/linura-palette-qualification.service",
    "qualification/v010/shell-runtime/fixtures/linura-quick-settings-qualification.service",
    "qualification/v010/shell-runtime/fixtures/linura-panel-qualification.service",
    "packaging/systemd/user/linurad.service",
    "packaging/wireplumber/linura-session-audio.lua",
    "packaging/arch/archiso/packages.linura",
    "packaging/arch/archiso/airootfs/etc/skel/.config/hypr/hyprland.lua",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationVisible.desktop",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationHidden.desktop",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationTerminal.desktop",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationForking.desktop",
    "qualification/v010/shell-runtime/fixtures/org.linura.QualificationStale.desktop",
)

# The guest invokes record-session.sh directly. Preserve the executable
# modes of the entire qualification script set through every tree rebase:
# a content-only checkout must never appear qualification-ready.
EXECUTABLE_RUNTIME_SCRIPTS = (
    "qualification/v010/shell-runtime/prepare-substrate.sh",
    "qualification/v010/shell-runtime/provision-shell-runtime.sh",
    "qualification/v010/shell-runtime/run-shell-runtime.sh",
    "qualification/v010/shell-runtime/start-vm.sh",
    "qualification/v010/shell-runtime/verify-substrate.py",
    "qualification/v010/workstation-acceptance/record-session.sh",
    "qualification/v010/workstation-acceptance/run-live-session.sh",
    "qualification/v010/workstation-acceptance/launch-interactive.sh",
    "qualification/v010/workstation-acceptance/capture-hardware-session.sh",
    "qualification/v010/workstation-acceptance/run-hardware-qualification.sh",
)

SANDBOX_LINES = (
    "NoNewPrivileges=yes",
    "PrivateTmp=yes",
    "ProtectSystem=strict",
    "RestrictAddressFamilies=AF_UNIX",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "UMask=0077",
)


def _load_toml(path: Path, label: str, failures: list[str]) -> dict:
    if not path.is_file() or path.is_symlink():
        failures.append(f"{label} missing or not a regular file: {path}")
        return {}
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as error:
        failures.append(f"{label} is invalid: {error}")
        return {}


def _runtime_dependency_tables(document: dict) -> list[dict]:
    tables: list[dict] = []
    for key in ("dependencies", "build-dependencies"):
        table = document.get(key)
        if isinstance(table, dict):
            tables.append(table)
    targets = document.get("target")
    if isinstance(targets, dict):
        for target in targets.values():
            if not isinstance(target, dict):
                continue
            for key in ("dependencies", "build-dependencies"):
                table = target.get(key)
                if isinstance(table, dict):
                    tables.append(table)
    return tables


def _local_runtime_dependency_paths(
    root: Path,
    start_manifest: str,
    failures: list[str],
) -> list[str]:
    root_resolved = root.resolve()
    start = root / start_manifest
    if not start.is_file() or start.is_symlink():
        failures.append(
            f"linurad runtime manifest missing or untrusted: {start_manifest}"
        )
        return []

    pending = [start]
    seen: set[Path] = set()
    dependency_paths: set[str] = set()
    while pending:
        manifest = pending.pop()
        resolved_manifest = manifest.resolve()
        if resolved_manifest in seen:
            continue
        seen.add(resolved_manifest)
        document = _load_toml(
            manifest,
            f"runtime Cargo manifest {manifest.relative_to(root)}",
            failures,
        )
        if not document:
            continue
        for table in _runtime_dependency_tables(document):
            for specification in table.values():
                if not isinstance(specification, dict):
                    continue
                relative_path = specification.get("path")
                if not isinstance(relative_path, str):
                    continue
                raw_manifest = manifest.parent / relative_path / "Cargo.toml"
                if not raw_manifest.is_file() or raw_manifest.is_symlink():
                    failures.append(
                        f"local runtime dependency manifest missing or untrusted: {raw_manifest}"
                    )
                    continue
                resolved_dependency = raw_manifest.resolve()
                try:
                    relative_manifest = resolved_dependency.relative_to(root_resolved)
                except ValueError:
                    failures.append(
                        f"local runtime dependency escapes repository root: {relative_path}"
                    )
                    continue
                dependency_paths.add(relative_manifest.parent.as_posix())
                if resolved_dependency not in seen:
                    pending.append(raw_manifest)
    return sorted(dependency_paths)


def validate(root: Path) -> list[str]:
    failures: list[str] = []
    contract = _load_toml(root / CONTRACT, "v0.10 shell runtime contract", failures)
    workstation = _load_toml(
        root / "contracts/v010-workstation-qualification.toml",
        "v0.10 workstation qualification contract",
        failures,
    )
    cache_substrate = _load_toml(
        root / SUBSTRATE_CONTRACT,
        "v0.10 shell runtime substrate contract",
        failures,
    )
    acceptance = _load_toml(
        root / ACCEPTANCE_CONTRACT,
        "v0.10 workstation acceptance contract",
        failures,
    )
    if not contract or not workstation or not cache_substrate or not acceptance:
        return failures
    for failure in validate_acceptance_contract(acceptance):
        failures.append(f"workstation acceptance contract: {failure}")

    if workstation.get("shell_runtime_qualification_contract") != CONTRACT:
        failures.append(
            "v0.10 workstation qualification must bind the shell runtime qualification contract"
        )
    if contract.get("substrate_contract") != SUBSTRATE_CONTRACT:
        failures.append(
            "shell runtime qualification must bind the cacheable substrate contract"
        )
    if contract.get("workstation_acceptance_contract") != ACCEPTANCE_CONTRACT:
        failures.append(
            "shell runtime qualification must bind the A/B/C workstation acceptance contract"
        )

    expected_scalars = {
        "schema_version": 1,
        "id": "qualification/v010-shell-runtime",
        "milestone": "v0.10.0",
        "state": "development-gate",
        "claim": "development-runtime-evidence-only",
        "target_profile": "arch-hyprland-v1",
        "workflow": WORKFLOW,
        "runner": "github-hosted-ubuntu-qemu-kvm",
        "runner_image": "ubuntu-26.04",
        "vm_acceleration": "kvm",
        "qt_quick_backend": "software",
        "vm_network_mac": "52:54:00:12:34:56",
        "vm_gpu_pci_bdf": "0000:01:00.0",
        "vm_gpu_vendor_id": "0x1af4",
        "vm_gpu_device_id": "0x1050",
        "vm_gpu_pm_no_soft_reset": True,
        "vm_disk_size_gib": 16,
        "runtime_disk_mode": "verified-private-disposable-persistent-copy",
        "runtime_root": "qualification/v010/shell-runtime",
    }
    for key, expected in expected_scalars.items():
        if contract.get(key) != expected:
            failures.append(f"shell runtime contract {key} must remain {expected!r}")

    expected_cache_substrate = {
        "schema_version": 1,
        "id": "qualification/v010-shell-runtime-substrate",
        "state": "development-prerequisite",
        "claim": "non-evidence-cacheable-substrate",
        "cache_namespace": "linura-v010-shell-substrate-v3",
        "builder": "qualification/v010/shell-runtime/prepare-substrate.sh",
        "verifier": "qualification/v010/shell-runtime/verify-substrate.py",
        "base_image_url": contract.get("base_image_url"),
        "base_image_checksum_url": contract.get("base_image_checksum_url"),
        "base_image_sha256": ARCH_DIGEST,
        "arch_archive_snapshot": contract.get("arch_archive_snapshot"),
        "arch_archive_url": contract.get("arch_archive_url"),
        "architecture": "x86_64",
        "vm_disk_size_gib": contract.get("vm_disk_size_gib"),
    }
    for key, expected in expected_cache_substrate.items():
        if cache_substrate.get(key) != expected:
            failures.append(f"shell runtime substrate {key} must remain {expected!r}")

    if cache_substrate.get("runtime_packages") != EXPECTED_RUNTIME_PACKAGES:
        failures.append(
            "shell runtime substrate runtime_packages drifted from the pinned runtime package set"
        )

    cache_policy = cache_substrate.get("cache_policy")
    if not isinstance(cache_policy, dict):
        failures.append("shell runtime substrate cache_policy is missing")
    else:
        for key in (
            "base_image_bytes",
            "prepared_guest_bytes",
            "cargo_dependency_bytes",
        ):
            if cache_policy.get(key) is not True:
                failures.append(
                    f"shell runtime substrate cache_policy.{key} must remain true"
                )
        for key in (
            "qualification_evidence",
            "linura_build_outputs",
            "guest_runtime_state",
            "release_support_promotion",
        ):
            if cache_policy.get(key) is not False:
                failures.append(
                    f"shell runtime substrate cache_policy.{key} must remain false"
                )

    if contract.get("required_components") != EXPECTED_COMPONENTS:
        failures.append(
            "shell runtime required_components drifted from the real authority/runtime matrix"
        )
    if contract.get("required_cases") != EXPECTED_CASES:
        failures.append(
            "shell runtime required_cases drifted from the executable qualification matrix"
        )

    base_url = contract.get("base_image_url")
    checksum_url = contract.get("base_image_checksum_url")
    if not isinstance(base_url, str):
        failures.append("shell runtime base_image_url must be a string")
    else:
        parsed = urlparse(base_url)
        if parsed.scheme != "https" or parsed.netloc != "geo.mirror.pkgbuild.com":
            failures.append(
                "shell runtime base image must use the official Arch mirror over HTTPS"
            )
        if "/images/v" not in parsed.path or "/latest/" in parsed.path:
            failures.append(
                "shell runtime base image must be version-addressed and never use latest"
            )
        if not re.search(r"/Arch-Linux-x86_64-cloudimg-[0-9.]+\.qcow2$", parsed.path):
            failures.append(
                "shell runtime base image must be an exact x86_64 Arch cloud image"
            )
    if (
        not isinstance(checksum_url, str)
        or not isinstance(base_url, str)
        or checksum_url != base_url + ".SHA256"
    ):
        failures.append(
            "shell runtime checksum URL must bind the exact version-addressed base image"
        )

    workstation_substrate = workstation.get("substrate", {})
    if contract.get("arch_archive_snapshot") != workstation_substrate.get(
        "snapshot_date"
    ):
        failures.append(
            "shell runtime Arch archive snapshot must match the v0.10 workstation substrate"
        )
    if contract.get("arch_archive_url") != workstation_substrate.get("repository_url"):
        failures.append(
            "shell runtime Arch archive URL must match the v0.10 workstation substrate"
        )

    evidence = contract.get("evidence")
    if not isinstance(evidence, dict):
        failures.append("shell runtime contract missing evidence")
    else:
        for key in (
            "source_sha_required",
            "base_image_digest_required",
            "prepared_substrate_digest_required",
            "runtime_versions_required",
            "package_versions_required",
            "guest_transcript_digest_required",
            "systemd_unit_evidence_required",
            "process_cgroup_evidence_required",
            "storage_capacity_required",
            "seat_drm_preflight_required",
            "ui_module_linkage_required",
            "qt_quick_backend_required",
            "authority_runtime_integrity_required",
            "audio_fixture_evidence_required",
            "transient_audit_evidence_required",
            "quick_settings_authority_path_required",
            "lifecycle_feedback_evidence_required",
            "workstation_panel_evidence_required",
            "workstation_shortcut_binding_evidence_required",
            "workstation_video_evidence_required",
        ):
            if evidence.get(key) is not True:
                failures.append(f"shell runtime evidence.{key} must remain true")
        if evidence.get("schema_version") != 1:
            failures.append("shell runtime evidence schema_version must remain 1")
        if evidence.get("result") != "passed":
            failures.append("shell runtime evidence result contract must remain passed")
        if evidence.get("release_support_promotion") is not False:
            failures.append(
                "shell runtime development evidence must never promote release support"
            )

    for relative in RUNTIME_FILES:
        path = root / relative
        if not path.is_file() or path.is_symlink():
            failures.append(
                f"shell runtime qualification file missing or untrusted: {relative}"
            )

    for relative in EXECUTABLE_RUNTIME_SCRIPTS:
        script = root / relative
        if (
            script.is_symlink()
            or not script.is_file()
            or not (stat.S_IMODE(script.stat().st_mode) & stat.S_IXUSR)
        ):
            failures.append(
                f"shell runtime qualification script not executable or untrusted: {relative}"
            )

    workflow_path = root / WORKFLOW
    parent_path = root / PARENT_WORKFLOW
    workflow = (
        workflow_path.read_text(encoding="utf-8") if workflow_path.is_file() else ""
    )
    parent = parent_path.read_text(encoding="utf-8") if parent_path.is_file() else ""
    required_workflow_fragments = (
        "name: v0.10 shell runtime qualification",
        "workflow_call:",
        "runs-on: ubuntu-26.04",
        "timeout-minutes: 90",
        "VM_ACCELERATION: kvm",
        "- name: Verify KVM device and grant the isolated runner access",
        '[[ "$VM_ACCELERATION" == kvm ]]\n          [[ -c /dev/kvm ]]',
        "[[ -c /dev/kvm ]]",
        "sudo chmod 0600 /dev/kvm",
        "[[ -r /dev/kvm && -w /dev/kvm ]]",
        '--acceleration "$VM_ACCELERATION"',
        "python3 tools/check_v010_shell_runtime_qualification.py",
        "installed_shell_bridge_sha=",
        "SHELL_BRIDGE_SHA256",
        '"shell_bridge_sha256": os.environ["SHELL_BRIDGE_SHA256"]',
        "--values tools/codex/versions.env",
        "read -r ACTIONLINT_SHA256",
        'rustup toolchain install "$RUST_VERSION" --profile minimal',
        "growpart:",
        'devices: ["/"]',
        "resize_rootfs: true",
        "guest root filesystem capacity contract not met",
        "set-name: eth0",
        "renderer: networkd",
        '--nic-mac "$QUALIFICATION_NIC_MAC"',
        "deadline=$((SECONDS + 420))",
        "'timeout 240 cloud-init status --wait --long'",
        "sudo -n modprobe virtio_gpu",
        "sudo -n systemctl enable seatd.service",
        "sudo -n systemctl start seatd.service",
        "dump_graphics_state",
        "sudo -n journalctl -u seatd.service -b --no-pager",
        'seat_group="$(stat -c \'%G\' "$seat_socket")"',
        '[[ "$card_name" =~ ^card[0-9]+$ ]] || continue',
        '[[ "${#drm_cards[@]}" -eq 1 ]]',
        'qualification_bdf="$(basename "$qualification_device")"',
        '[[ "$qualification_bdf" == "$QUALIFICATION_GPU_PCI_BDF" ]]',
        '[[ "$qualification_vendor" == "$QUALIFICATION_GPU_VENDOR_ID" ]]',
        '[[ "$qualification_device_id" == "$QUALIFICATION_GPU_DEVICE_ID" ]]',
        "unexpected graphical seat setup pipeline width",
        'pipeline_status=("${PIPESTATUS[@]}")',
        '"$ARTIFACT_DIR/seatd-journal.log"',
        "pipewire-snapshot-initial.txt",
        "quick-settings-audio-fixture.txt",
        '"disk_size_gib": contract["vm_disk_size_gib"]',
        "prepared immutable Arch runtime substrate",
        "needs: [substrate, display-build]",
        "Retain exact-source compositor candidate for this runtime",
        "Download this workflow attempt's compositor candidate",
        "python3 tools/hyprland_display_candidate.py",
        '--candidate "$LINURA_WORK_DIR/s21-candidate" --source-sha "$SOURCE_SHA"',
        "for name in Hyprland integration-build.h prepared-substrate.json staged-source.json candidate.json; do",
        '"$LINURA_WORK_DIR/s21-candidate/$name"',
        "install -d -o root -g root -m 0700 /opt/linura-s21-candidate",
        "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        "linura-v010-prepared-v1-",
        "hashFiles('contracts/v010-shell-runtime-substrate.toml', 'qualification/v010/shell-runtime/prepare-substrate.sh', 'tools/arch_qualification_package_inputs.py', 'contracts/s21-hyprland-build-environment.toml', 'tools/hyprland_display_environment.py')",
        "qualification/v010/shell-runtime/prepare-substrate.sh",
        "qualification/v010/shell-runtime/verify-substrate.py",
        "fail-on-cache-miss: true",
        "Restore Cargo dependency inputs",
        "RELEASE_TARGET: x86_64-unknown-linux-gnu",
        "Establish release-compatible Rust build envelope",
        "SOURCE_DATE_EPOCH=%s",
        "CARGO_INCREMENTAL=0",
        "TZ=UTC",
        "LANG=C.UTF-8",
        "LC_ALL=C.UTF-8",
        "RUSTFLAGS=--remap-path-prefix=%s=/workspace",
        'cargo build --workspace --release --locked --target "$RELEASE_TARGET"',
        "$LINURA_CARGO_TARGET/$RELEASE_TARGET/release/linurad",
        "LINURAD_SHA256=%s",
        "SESSION_AUDIO_HELPER_SHA256=%s",
        "bash qualification/v010/shell-runtime/start-vm.sh",
        '--qmp-socket "$native_input_socket"',
        "umask 077",
        "timeout --signal=TERM --kill-after=5s 900 /usr/bin/python3 -I -S qualification/v010/session-security/qualify-native-auth.py",
        "for name in linura-backlight-worker linura-backlight-probe; do",
        "provision-native-session.py --backlight-absence'",
        "check-native-session.py --backlight-absence --storage-inventory'",
        '--storage-inventory --qmp-socket "$native_input_socket"',
        'storage = json.loads(report.read_bytes())["storage_inventory"]',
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
        'observed = json.loads(report.read_bytes())["backlight_absence"]',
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
        '--bootstrap "$ARTIFACT_DIR/s17-native-bootstrap.json"',
        '"$ARTIFACT_DIR/s17-native-authentication.json"',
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
        '"$ARTIFACT_DIR/s17-native-suspend.json"',
        '"$ARTIFACT_DIR/s17-native-suspend-digests.sha256"',
        "start-vm.sh --persistent             --mode automated",
        "for purpose in logout reboot power-off; do",
        "timeout --signal=TERM --kill-after=5s 180 /usr/bin/python3 -I -S qualification/v010/session-security/qualify-native-transition.py",
        "timeout --signal=TERM --kill-after=5s 600 /usr/bin/python3 -I -S qualification/v010/session-security/qualify-native-transition.py",
        '"$ARTIFACT_DIR/s17-native-terminating-digests.sha256"',
        'vm_directory="$(mktemp -d "$LINURA_VM_DIR/linura-s17-disk.XXXXXX")"',
        'vm_image="$vm_directory/guest.qcow2"',
        'source_archive="$LINURA_WORK_DIR/linura-source.tar.gz"',
        'chmod 0600 "$vm_image"',
        "/usr/bin/python3 -I -S qualification/v010/session-security/guard-disposable-disk.py",
        '--source "$PREPARED_IMAGE" --copy "$vm_image"',
        '--source "$PREPARED_IMAGE" --copy "$VM_IMAGE"',
        '--expected-source-sha "$PREPARED_IMAGE_SHA256" --phase before',
        '--expected-source-sha "$PREPARED_IMAGE_SHA256" --phase after',
        "--mode automated",
        "--display none",
        "cloud-localds",
        "QUALIFICATION_NIC_MAC: 52:54:00:12:34:56",
        'QUALIFICATION_GPU_PCI_BDF: "0000:01:00.0"',
        'QUALIFICATION_GPU_VENDOR_ID: "0x1af4"',
        'QUALIFICATION_GPU_DEVICE_ID: "0x1050"',
        "QUALIFICATION_DISK_GIB: 16",
        'qemu-img resize "$vm_image" "${QUALIFICATION_DISK_GIB}G"',
        'macaddress: "$QUALIFICATION_NIC_MAC"',
        "Environment=SEATD_VTBOUND=0",
        '"$ARTIFACT_DIR/seat-drm-setup.log"',
        'seat_setup_pipeline_status=("${PIPESTATUS[@]}")',
        'pipewire_fixture_props = artifacts / "pipewire-fixture-props.txt"',
        'cp --reflink=auto "$PREPARED_IMAGE" "$vm_image"',
        "install -d -o root -g root -m 0700 /run/linura-source-stage",
        "install -o root -g root -m 0600 /dev/null /run/linura-source-stage/source.tar.gz",
        "test \"$(stat -c '%u:%g:%a:%h:%F' \"$archive\")\" = '0:0:600:1:regular file'",
        'printf \'%s  %s\\n\' "$expected_sha256" "$archive" | sha256sum --check --strict',
        "--no-same-owner --no-same-permissions",
        'test -z "$(find "$source_root" -xdev \\( -type d -o -type f \\) -perm /022 -print -quit)"',
        'test -z "$(find "$source_root" -xdev \\( -type d -o -type f \\) ! -user root -print -quit)"',
        'test -z "$(find "$source_root" -xdev \\( -type d -o -type f \\) ! -group root -print -quit)"',
        'test -z "$(find "$source_root" -xdev -type l -print -quit)"',
        '"$ARTIFACT_DIR/guest-storage.txt"',
        "prepared-substrate-manifest.json",
        "prepared-substrate-packages.txt",
        "prepared substrate package universe drifted before qualification",
        "git archive --format=tar.gz",
        "linura@127.0.0.1:/tmp/linurad-qualification",
        "installed linurad digest does not match exact-source build",
        "installed session-audio helper digest does not match exact source",
        "runtime-install-integrity.txt",
        "provision-shell-runtime.sh",
        "run-shell-runtime.sh",
        "ui-module-linkage.txt",
        "bridge-module-linkage.txt",
        "qt-quick-rendering.env",
        "authority-runtime-integrity.txt",
        "pipewire-fixture-create.txt",
        "quick-settings-observation.txt",
        "quick-settings-session1-effect.txt",
        "quick-settings-audit.txt",
        "quick-settings-precondition-drift.txt",
        "quick-settings-service-loss.txt",
        "quick-settings-restart-recovery.txt",
        "lifecycle-feedback-success.txt",
        "lifecycle-feedback-precondition-drift.txt",
        "workstation-panel.txt",
        "workstation-panel-monitors.json",
        "workstation-panel-shortcuts.json",
        "Verify automated workstation recording",
        "tools/workstation_acceptance.py",
        "workstation-runtime.mkv",
        "workstation-runtime.metadata.json",
        "workstation-runtime.sha256",
        "expected_recording_sha",
        "expected_recording_name",
        "recording metadata source SHA mismatch",
        "recording metadata digest mismatch",
        "recording digest file mismatch",
        '"workstation_acceptance_contract": {',
        "compression-level: 0",
        '"workstation_recording": {',
        '"scope": "captured-automated-wayland-session"',
        "workstation_panel_values = {}",
        '"global_shortcuts_bound",',
        '"keyboard_entry_focused",',
        '"tray_keyboard_focus_restored",',
        "workstation panel/tray/status evidence is not positive",
        "workstation status clock evidence did not advance",
        "workstation tray bounded-overflow evidence is invalid",
        "workstation tray action evidence did not record both primary activations",
        "workstation tray menu evidence did not record exactly one native menu display",
        '"tray_menu_requests"',
        '"prepared_substrate": {',
        "PREPARED_IMAGE_SHA256",
        '"qt_quick_backend": rendering_backend',
        'contract["qt_quick_backend"]',
        "package-versions.txt",
        '"runtime_packages": package_versions',
        '"linurad_sha256": os.environ["LINURAD_SHA256"]',
        '"session_audio_helper_sha256": os.environ["SESSION_AUDIO_HELPER_SHA256"]',
        '"scope": "real-session-authority"',
        '"substrate_contract": {',
        "SUBSTRATE_CONTRACT",
        "V010-SHELL-RUNTIME-EVIDENCE.json",
        "V010-SHELL-RUNTIME-EVIDENCE.sha256",
        "release_support_promotion",
    )
    for fragment in required_workflow_fragments:
        if fragment not in workflow:
            failures.append(f"shell runtime workflow missing: {fragment}")
    package_set_marker = "required_packages = {"
    if package_set_marker not in workflow:
        failures.append(
            "shell runtime workflow missing exact runtime package evidence set"
        )
    else:
        package_set = workflow.split(package_set_marker, 1)[1].split("}", 1)[0]
        for required_package in EXPECTED_RUNTIME_PACKAGES:
            if f'"{required_package}"' not in package_set:
                failures.append(
                    f"shell runtime evidence package set must include {required_package}"
                )

    def workflow_step_block(text: str, step_name: str) -> str:
        marker = f"- name: {step_name}"
        if marker not in text:
            return ""
        remainder = text.split(marker, 1)[1]
        return remainder.split("\n      - name:", 1)[0]

    # Shared source names occur in several digest lists. Presence elsewhere
    # cannot replace the binding for the step that actually used the input.
    for step_name in (
        "Qualify real S17 owner authentication and retained recovery",
        "Qualify real managed S17 suspend and observe-only recovery",
        "Qualify native S17 terminating transitions without effect replay",
    ):
        step = workflow_step_block(workflow, step_name)
        if "authentication" not in step_name and '--vm-log "$VM_LOG"' not in step:
            failures.append(
                f"shell runtime workflow missing {step_name} prompt log binding"
            )
        for fragment in (
            "qualification/v010/session-security/native-assistive-fixture.py \\",
            "qualification/v010/session-security/native-assistive-probe.cpp \\",
            "qualification/v010/session-security/native-assistive-prompt.h \\",
            '"$ARTIFACT_DIR/s17-native-assistive-binary.sha256" \\',
        ):
            if fragment not in step:
                failures.append(
                    f"shell runtime workflow missing {step_name} input binding: {fragment}"
                )

    prepared_hash = (
        "hashFiles('contracts/v010-shell-runtime-substrate.toml', "
        "'qualification/v010/shell-runtime/prepare-substrate.sh', "
        "'tools/arch_qualification_package_inputs.py', "
        "'contracts/s21-hyprland-build-environment.toml', 'tools/hyprland_display_environment.py')"
    )
    restore_blocks = workflow.split("- name: Restore prepared runtime substrate")
    if len(restore_blocks) != 3:
        failures.append(
            "shell runtime workflow must restore prepared substrate exactly once in builder and runtime jobs"
        )
    for block in restore_blocks[1:]:
        block = block.split("\n      - name:", 1)[0]
        if "linura-v010-prepared-v1-" not in block or prepared_hash not in block:
            failures.append(
                "prepared runtime cache key must bind substrate contract and builder"
            )
    for lane in ("S21 kernel hotplug", "S21 display effects"):
        restore = workflow_step_block(workflow, f"Restore Arch image for {lane}")
        if (
            "linura-v010-prepared-v1-" not in restore
            or prepared_hash not in restore
            or "fail-on-cache-miss: true" not in restore
        ):
            failures.append(
                f"{lane} cache key must bind the verified Arch substrate and fail closed on misses"
            )

    save_block = workflow_step_block(workflow, "Save prepared runtime substrate")
    if "cache-primary-key" not in save_block:
        failures.append(
            "prepared runtime substrate must be saved under the exact restored key"
        )

    runtime_restore_index = workflow.rfind("- name: Restore prepared runtime substrate")
    runtime_restore = ""
    if runtime_restore_index >= 0:
        runtime_restore = workflow[runtime_restore_index:].split("\n      - name:", 1)[
            0
        ]
    if "fail-on-cache-miss: true" not in runtime_restore:
        failures.append(
            "exact-source runtime must fail closed if prepared substrate is unavailable"
        )

    builder_step = workflow_step_block(
        workflow, "Build sanitized prepared runtime substrate"
    )
    substrate_kvm = workflow_step_block(workflow, "Verify substrate builder KVM access")
    for required in (
        "if: steps.prepared-substrate.outputs.cache-hit != 'true'",
        '[[ "$VM_ACCELERATION" == kvm ]]',
        "[[ -c /dev/kvm ]]",
        'sudo chown "$(id -u):$(id -g)" /dev/kvm',
        "sudo chmod 0600 /dev/kvm",
        'test "$(stat -c \'%u:%g:%a:%F\' /dev/kvm)" = "$(id -u):$(id -g):600:character special file"',
        "[[ -r /dev/kvm && -w /dev/kvm ]]",
    ):
        if required not in substrate_kvm:
            failures.append(
                "substrate builder requires verified private KVM access: " + required
            )
    if (
        substrate_kvm
        and builder_step
        and workflow.index("- name: Verify substrate builder KVM access")
        > workflow.index("- name: Build sanitized prepared runtime substrate")
    ):
        failures.append("substrate builder KVM readiness must precede VM preparation")
    if "prepare-substrate.sh" not in builder_step:
        failures.append(
            "prepared substrate cache miss must invoke the repository-owned builder"
        )

    base_cache_step = workflow_step_block(
        workflow, "Restore official Arch base-image cache"
    )
    if (
        "path: ${{ env.LINURA_VM_BASE_DIR }}/arch-v010-shell.qcow2"
        not in base_cache_step
        or "path: ${{ env.LINURA_VM_DIR }}" in base_cache_step
    ):
        failures.append("official base-image cache must use a stable prerequisite path")
    base_image_step = workflow_step_block(
        workflow, "Download and verify official Arch base image"
    )
    for fragment in (
        'image="$LINURA_VM_BASE_DIR/arch-v010-shell.qcow2"',
        'destination="$LINURA_VM_DIR/arch-v010-shell.qcow2"',
        'digest="$BASE_IMAGE_SHA256"',
        """--proto '=https' --proto-redir '=https'""",
        '--max-filesize 1073741824 --output "$incoming" "$BASE_IMAGE_DOWNLOAD_URL"',
        'printf \'%s  %s\\n\' "$digest" "$incoming" | sha256sum --check --strict',
        'ln -- "$incoming" "$image"',
        '[[ -f "$image" && ! -L "$image" ]]',
        'test "$(stat -c %h "$image")" = 1',
        '[[ ! -e "$destination" && ! -L "$destination" ]]',
        'cp -- "$image" "$destination"',
        'printf \'%s  %s\\n\' "$digest" "$destination" | sha256sum --check --strict',
    ):
        if fragment not in base_image_step:
            failures.append(
                "official base image must be verified and copied into a fresh private run: "
                + fragment
            )
    cached_base_check = (
        'if [[ -f "$image" ]] && ! printf \'%s  %s\\n\' "$digest" "$image" '
        "| sha256sum --check --strict; then"
    )
    final_base_check = (
        'printf \'%s  %s\\n\' "$digest" "$image" | sha256sum --check --strict'
    )
    if cached_base_check not in base_image_step:
        failures.append(
            "prepared substrate builder must digest-verify a restored official base image before reuse"
        )
    if final_base_check not in base_image_step:
        failures.append(
            "prepared substrate builder must digest-verify the official base image before construction"
        )
    for key, expected in (
        ("BASE_IMAGE_SHA256", ARCH_DIGEST),
        ("BASE_IMAGE_DOWNLOAD_URL", ARCH_TRANSPORT),
    ):
        if re.findall(rf"^  {key}: (\S+)$", workflow, re.M) != [expected]:
            failures.append(f"official base image must use the reviewed {key}")

    runtime_job_index = workflow.find("  runtime:")
    if runtime_job_index < 0:
        failures.append("shell runtime workflow missing runtime job")
        runtime_job = ""
    else:
        runtime_job = workflow[runtime_job_index:]
    if "pacman -Syu" in runtime_job:
        failures.append(
            "exact-source runtime job must not rebuild the prepared Arch package substrate"
        )
    if "linura-v010-pacman" in workflow:
        failures.append("v0.10 runtime must not use the obsolete package-payload cache")
    if "tar -xzf /tmp/linura-source.tar.gz" in runtime_job:
        failures.append(
            "exact-source provisioning must not preserve archive ownership or permissions"
        )
    # S17 power-off recovery needs persistence across QEMU exit, but only on the
    # separately guarded private copy. Preserve the former no-writable-substrate
    # assertion: no other persistent launch, image substitution or extra flag is
    # admitted. The default shared launcher remains snapshot/disposable.
    launches = re.findall(
        r"bash qualification/v010/shell-runtime/start-vm\.sh\s+(.*?)\s+>",
        runtime_job.replace("\\\n", " "),
        re.DOTALL,
    )
    expected_launch = [
        "--persistent",
        "--mode",
        "automated",
        "--display",
        "none",
        "--acceleration",
        "$VM_ACCELERATION",
        "--image",
        "$VM_IMAGE",
        "--seed",
        "$SEED_IMAGE",
        "--memory",
        "6144",
        "--cpus",
        "4",
        "--nic-mac",
        "$QUALIFICATION_NIC_MAC",
        "--ssh-port",
        "2223",
        "--storage-inventory",
        "--qmp-socket",
    ]
    try:
        actual_launches = [
            shlex.split(value.replace("\\\n", " ")) for value in launches
        ]
    except ValueError:
        actual_launches = []
    if (
        actual_launches
        != [
            expected_launch + ["$native_input_socket"],
            expected_launch + ["$NATIVE_INPUT_SOCKET"],
        ]
        or runtime_job.count("--persistent") != 2
        or runtime_job.count('--acceleration "$VM_ACCELERATION"') != 2
    ):
        failures.append(
            "exact-source qualification runtime must remain snapshot/disposable except for its two exact guarded S17 private-copy boots"
        )
    if 'cp --reflink=auto "$PREPARED_IMAGE" "$vm_image"' not in runtime_job:
        failures.append(
            "exact-source runtime must clone the verified prepared substrate"
        )

    if isinstance(base_url, str) and f"BASE_IMAGE_URL: {base_url}" not in workflow:
        failures.append("shell runtime workflow base image does not match its contract")
    if (
        isinstance(checksum_url, str)
        and f"BASE_IMAGE_CHECKSUM_URL: {checksum_url}" not in workflow
    ):
        failures.append(
            "shell runtime workflow checksum URL does not match its contract"
        )
    archive_url = contract.get("arch_archive_url")
    if (
        isinstance(archive_url, str)
        and f"ARCH_ARCHIVE_URL: {archive_url}" not in workflow
    ):
        failures.append(
            "shell runtime workflow archive URL does not match its contract"
        )
    for forbidden in ("continue-on-error:", "/images/latest/", "runs-on: self-hosted"):
        if forbidden in workflow:
            failures.append(
                f"shell runtime workflow contains forbidden weakening: {forbidden}"
            )
    for forbidden_cache_path in (
        "linura-v010-evidence-cache",
        "linura-v010-runtime-binary-cache",
        "linura-v010-pacman",
    ):
        if forbidden_cache_path in workflow or forbidden_cache_path in parent:
            failures.append(
                f"shell runtime qualification must not cache evidence or Linura build outputs: {forbidden_cache_path}"
            )

    for cache_workflow, label, build_marker in (
        (workflow, "runtime", "- name: Build exact-source Linura session authority"),
        (
            parent,
            "parent",
            "- name: Verify roadmap, support and v0.10 qualification contracts",
        ),
    ):
        cache_step = (
            "      - name: Restore Cargo dependency inputs\n"
            "        uses: ./.github/actions/cargo-input-cache\n"
            "        with:\n"
            "          namespace: canonical-ci\n"
            "          rust-version: ${{ env.RUST_VERSION }}\n\n"
        )
        before_build = cache_workflow.split(build_marker, 1)[0]
        if (
            cache_workflow.count("uses: ./.github/actions/cargo-input-cache") != 1
            or cache_step not in before_build
        ):
            failures.append(
                f"shell runtime {label} must use the reviewed Cargo input cache "
                "before building, without Linura build outputs"
            )

    parent_fragments = (
        '".github/actions/cargo-input-cache/**"',
        '"tools/codex/cargo_inputs.py"',
        '".github/workflows/v010-shell-runtime-qualification.yml"',
        '"contracts/v010-shell-runtime-qualification.toml"',
        '"contracts/v010-shell-runtime-substrate.toml"',
        '"contracts/v010-workstation-acceptance.toml"',
        '"tools/workstation_acceptance.py"',
        '"tests/tooling/test_workstation_acceptance.py"',
        '"qualification/v010/workstation-acceptance/**"',
        '"apps/linura-shell/**"',
        '"apps/linurad/**"',
        '"packaging/systemd/user/linurad.service"',
        '"packaging/wireplumber/linura-session-audio.lua"',
        '"crates/linura-core/**"',
        '"crates/linura-dbus/**"',
        '"crates/linura-observation/**"',
        '"crates/linura-observation-control/**"',
        '"crates/linura-linux-observation/**"',
        '"crates/linura-protocol/**"',
        '"crates/linura-planner/**"',
        '"crates/linura-policy/**"',
        '"crates/linura-provider-sdk/**"',
        '"crates/linura-control/**"',
        '"Cargo.toml"',
        '"Cargo.lock"',
        '"qualification/v010/shell-runtime/**"',
        "shell-runtime:",
        "uses: ./.github/workflows/v010-shell-runtime-qualification.yml",
        "source_sha: ${{ inputs.source_sha || github.event.pull_request.head.sha || github.sha }}",
        "tests.tooling.test_workstation_acceptance",
    )
    for fragment in parent_fragments:
        if fragment not in parent:
            failures.append(
                f"v0.10 parent qualification workflow missing shell runtime gate: {fragment}"
            )

    for dependency_path in _local_runtime_dependency_paths(
        root,
        "apps/linurad/Cargo.toml",
        failures,
    ):
        trigger = f'"{dependency_path}/**"'
        if trigger not in parent:
            failures.append(
                f"v0.10 parent qualification workflow missing linurad local dependency trigger: {trigger}"
            )

    production_packages_path = root / "packaging/arch/archiso/packages.linura"
    if production_packages_path.is_file() and not production_packages_path.is_symlink():
        production_packages = {
            line.strip()
            for line in production_packages_path.read_text(
                encoding="utf-8"
            ).splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        }
        if "pipewire-audio" not in production_packages:
            failures.append(
                "production Arch package contract must include pipewire-audio exercised by Quick Settings qualification"
            )

    parent_runtime_index = parent.find("  shell-runtime:")
    if parent_runtime_index >= 0:
        parent_runtime_block = parent[parent_runtime_index:]
        if re.search(r"(?m)^\s+needs:", parent_runtime_block):
            failures.append(
                "v0.10 contract and shell runtime qualification must remain parallel independent gates"
            )

    production_service = (
        root / "packaging/systemd/user/linura-shell.service"
    ).read_text(encoding="utf-8")
    production_service_lines = set(production_service.splitlines())
    if any(
        line.startswith("Environment=QT_QUICK_BACKEND=")
        for line in production_service_lines
    ):
        failures.append(
            "production shell service must not pin the qualification-only Qt Quick software backend"
        )
    qualification_services = {
        "linura-shell-qualification.service": "ExecStart=/usr/bin/quickshell -n -p /opt/linura-source/apps/linura-shell/qualification-controller.qml",
        "linura-palette-qualification.service": "ExecStart=/usr/bin/quickshell -n -p /opt/linura-source/apps/linura-shell/qualification-palette.qml",
        "linura-quick-settings-qualification.service": "ExecStart=/usr/bin/quickshell -n -p /opt/linura-source/apps/linura-shell/qualification-quick-settings.qml",
        "linura-panel-qualification.service": "ExecStart=/usr/bin/quickshell -n -p /opt/linura-source/apps/linura-shell/qualification-panel.qml",
    }
    for service_name, expected_exec_start in qualification_services.items():
        service = (
            root / "qualification/v010/shell-runtime/fixtures" / service_name
        ).read_text(encoding="utf-8")
        service_lines = set(service.splitlines())
        if expected_exec_start not in service_lines:
            failures.append(
                f"{service_name} must launch the raw qualification entrypoint from the Linura Shell root"
            )
        for environment_line in (
            "Environment=QS_DISABLE_FILE_WATCHER=1",
            "Environment=QML2_IMPORT_PATH=/usr/local/lib/qt6/qml",
            "Environment=QT_QUICK_BACKEND=software",
        ):
            if environment_line not in service_lines:
                failures.append(
                    f"{service_name} must pin the qualification runtime environment: {environment_line}"
                )
        for runtime_line in (
            "RuntimeDirectory=quickshell",
            "RuntimeDirectoryMode=0700",
            "ReadWritePaths=%t/quickshell",
        ):
            if runtime_line not in service_lines:
                failures.append(
                    f"{service_name} must explicitly own the bounded Quickshell runtime directory: {runtime_line}"
                )
        for line in SANDBOX_LINES:
            if line not in production_service_lines:
                failures.append(
                    f"production shell service unexpectedly lacks sandbox line: {line}"
                )
            if line not in service_lines:
                failures.append(
                    f"{service_name} must preserve production shell sandbox line: {line}"
                )

    controller = (root / "apps/linura-shell/qualification-controller.qml").read_text(
        encoding="utf-8"
    )
    for fragment in (
        "//@ pragma ShellId linura-qualification-controller",
        "import qs.integrations.xdg as Xdg",
        "Xdg.ApplicationLauncherController {",
        'target: "linura.shell-qualification"',
        "function launch(applicationId: string, requestGeneration: int): string",
        "launcher.launchApplication(applicationId, requestGeneration)",
    ):
        if fragment not in controller:
            failures.append(
                f"controller runtime fixture missing production binding: {fragment}"
            )
    if "../../../../apps/linura-shell" in controller:
        failures.append(
            "controller runtime fixture must not use a cross-root relative QML import"
        )

    palette = (root / "apps/linura-shell/qualification-palette.qml").read_text(
        encoding="utf-8"
    )
    for fragment in (
        "//@ pragma ShellId linura-qualification-palette",
        'import "plugins/command-palette" as Palette',
        "Palette.CommandPalette {",
        'target: "linura.palette-qualification"',
        "palette.completeApplicationRequest(status, requestGeneration)",
    ):
        if fragment not in palette:
            failures.append(
                f"palette runtime fixture missing production binding: {fragment}"
            )
    if "../../../../apps/linura-shell" in palette:
        failures.append(
            "palette runtime fixture must not use a cross-root relative QML import"
        )
    if "qs.plugins.command-palette" in palette:
        failures.append(
            "palette runtime fixture must not use an invalid hyphenated qs module path"
        )

    quick_settings = (
        root / "apps/linura-shell/qualification-quick-settings.qml"
    ).read_text(encoding="utf-8")
    for fragment in (
        "//@ pragma ShellId linura-qualification-quick-settings",
        "import Quickshell.Io",
        "import org.linura.ShellBridge 1.0",
        'import "plugins/quick-settings" as QuickSettings',
        "AudioSessionController {",
        "QuickSettings.QuickSettingsPanel {",
        'target: "linura.quick-settings-qualification"',
        "audioController.beginVolumeDraft()",
        "audioController.setVolume(volumePercent)",
    ):
        if fragment not in quick_settings:
            failures.append(
                f"Quick Settings runtime fixture missing real production binding: {fragment}"
            )
    for forbidden in (
        "MockAudio",
        "FakeAudio",
        "wpctl",
        "wpexec",
        "SetAudioOutputVolume",
    ):
        if forbidden in quick_settings:
            failures.append(
                f"Quick Settings runtime fixture must not bypass the production bridge: {forbidden}"
            )

    panel_fixture = (root / "apps/linura-shell/qualification-panel.qml").read_text(
        encoding="utf-8"
    )
    for fragment in (
        "//@ pragma ShellId linura-panel-qualification",
        "Panel.WorkstationPanel {",
        'target: "linura.panel-qualification"',
        "GlobalShortcut {",
        'name: "workstationPanel"',
        "onPressed: workstationPanel.focusPanel(0)",
        "workstationPanel.focusPanel(0)",
        "workstationPanel.panelKeyboardEntryFocused(0)",
        "workstationPanel.activateCommandPaletteControl(0)",
        "workstationPanel.activateQuickSettingsControl(0)",
        "workstationPanel.activateControlCenterControl(0)",
        "workstationPanel.activateWorkspaceControl(0, workspaceId)",
        "property bool hasMenu: true",
        "property bool onlyMenu: true",
        "function trayMenuCount(): int",
    ):
        if fragment not in panel_fixture:
            failures.append(
                f"workstation panel runtime fixture must activate real production controls: {fragment}"
            )
    for forbidden in (
        "workstationPanel.commandPaletteRequested(",
        "workstationPanel.quickSettingsRequested(",
        "workstationPanel.controlCenterRequested(",
        "workstationPanel.workspaceRequested(",
    ):
        if forbidden in panel_fixture:
            failures.append(
                f"workstation panel runtime fixture must not emit product output signals directly: {forbidden}"
            )

    run_script = root / "qualification/v010/shell-runtime/run-shell-runtime.sh"
    provision_script = (
        root / "qualification/v010/shell-runtime/provision-shell-runtime.sh"
    )
    vm_launcher = root / "qualification/v010/shell-runtime/start-vm.sh"
    recorder_script = (
        root / "qualification/v010/workstation-acceptance/record-session.sh"
    )
    live_session_script = (
        root / "qualification/v010/workstation-acceptance/run-live-session.sh"
    )
    interactive_launcher = (
        root / "qualification/v010/workstation-acceptance/launch-interactive.sh"
    )
    hardware_capture_script = (
        root / "qualification/v010/workstation-acceptance/capture-hardware-session.sh"
    )
    hardware_runner_script = (
        root / "qualification/v010/workstation-acceptance/run-hardware-qualification.sh"
    )
    acceptance_tool = root / "tools/workstation_acceptance.py"
    q11_orchestrator = root / "tools/workstation_q11_runner.py"
    prepare_substrate_script = (
        root / "qualification/v010/shell-runtime/prepare-substrate.sh"
    )
    verify_substrate_script = (
        root / "qualification/v010/shell-runtime/verify-substrate.py"
    )

    if provision_script.is_file():
        provision_text = provision_script.read_text(encoding="utf-8")
        for fragment in (
            "ui_module_dir=/usr/local/lib/qt6/qml/org/linura/UI",
            'ui_plugin="$ui_module_dir/liblinura-uiplugin.so"',
            'ui_backing="$ui_module_dir/liblinura-ui.so"',
            'ui_linkage="$(ldd "$ui_plugin")"',
            "Linura UI QML plugin has unresolved installed dependencies",
            "Linura UI QML plugin did not resolve its backing library from the module directory",
            "bridge_module_dir=/usr/local/lib/qt6/qml/org/linura/ShellBridge",
            'bridge_plugin="$bridge_module_dir/liblinura-shell-bridgeplugin.so"',
            'bridge_backing="$bridge_module_dir/liblinura-shell-bridge.so"',
            'bridge_linkage="$(ldd "$bridge_plugin")"',
            "Linura ShellBridge QML plugin has unresolved installed dependencies",
            "Linura ShellBridge QML plugin did not resolve its backing library from the module directory",
            "cmake --build",
            "cmake --install",
            'install -o root -g root -m 0755 "$linurad_binary" /usr/bin/linurad',
            "install -o root -g root -m 0644",
            "/usr/lib/linura/linura-session-audio.lua",
        ):
            if fragment not in provision_text:
                failures.append(
                    f"shell runtime provisioning missing QML module dependency-closure proof: {fragment}"
                )

    for script in (
        run_script,
        provision_script,
        vm_launcher,
        recorder_script,
        live_session_script,
        interactive_launcher,
        hardware_capture_script,
        hardware_runner_script,
        prepare_substrate_script,
    ):
        completed = subprocess.run(
            ["bash", "-n", str(script)],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            failures.append(
                f"invalid shell runtime script {script.relative_to(root)}: {completed.stderr.strip()}"
            )

    if verify_substrate_script.is_file():
        verify_source = verify_substrate_script.read_text(encoding="utf-8")
        try:
            compile(verify_source, str(verify_substrate_script), "exec")
        except SyntaxError as error:
            failures.append(f"invalid prepared-substrate verifier: {error}")

    if hardware_runner_script.is_file():
        hardware_runner_text = hardware_runner_script.read_text(encoding="utf-8")
        for fragment in (
            'case "$command_name" in',
            "cases)",
            "hardware-cases --json",
            "case-request)",
            "hardware-case-request",
            "run-requests)",
            "hardware-run-requests",
            "begin-run)",
            "record-case)",
            "finalize-run)",
            "status)",
            'orchestrator="$source_root/tools/workstation_q11_runner.py"',
            "fixture-check)",
            "capture)",
            "this runner cannot set release evidence readiness",
        ):
            if fragment not in hardware_runner_text:
                failures.append(
                    f"Level C hardware runner missing bounded case protocol: {fragment}"
                )
        for forbidden in (
            "eval ",
            "bash -c",
            "sh -c",
            'exec "$@"',
            'command "$@"',
            "--command",
            "--argv",
        ):
            if forbidden in hardware_runner_text:
                failures.append(
                    f"Level C hardware runner contains forbidden generic command surface: {forbidden}"
                )

    if hardware_capture_script.is_file():
        hardware_capture_text = hardware_capture_script.read_text(encoding="utf-8")
        for fragment in (
            "source_checkout_matches() {",
            "status --porcelain=v1 --untracked-files=all",
            'source_checkout_matches || fail "Level C source checkout changed before recorder start"',
            "Level C source checkout changed before recording finalization",
            "Level C source checkout changed during recording finalization",
            "Level C source checkout changed before snapshot finalization",
            "Level C source checkout changed during evidence publication",
            '--digest-file "$evidence_root/$evidence_basename.sha256"',
            'virtualization="$(systemd-detect-virt 2>/dev/null)"',
            "virtualization_status=$?",
            '[[ "$virtualization_status" -eq 1 ]]',
            "Level C physicality probe failed with status",
            "fixture-check",
            "fixture_contract_sha256",
            'virtualization="none"',
            "fully clean exact-source checkout",
            "record=0",
            "--record) record=1",
            'if [[ "$record" -eq 0 ]]; then',
            "without screen recording",
            "supporting evidence only; all Q11 cases must pass",
            "sanitize-monitors",
        ):
            if fragment not in hardware_capture_text:
                failures.append(
                    f"Level C hardware capture missing physical/fail-closed boundary: {fragment}"
                )

    if hardware_capture_script.is_file():
        hardware_capture_text = hardware_capture_script.read_text(encoding="utf-8")
        if hardware_capture_text.count("source_checkout_matches") < 8:
            failures.append(
                "Level C hardware capture missing exact-source finalization invariant"
            )
        if any(
            line.strip() == "hyprctl monitors -j"
            for line in hardware_capture_text.splitlines()
        ):
            failures.append(
                "Level C hardware capture must sanitize Hyprland monitor evidence before retention"
            )

    if hardware_capture_script.is_file():
        hardware_capture_text = hardware_capture_script.read_text(encoding="utf-8")
        opt_out = hardware_capture_text.find('if [[ "$record" -eq 0 ]]; then')
        stale_cleanup = hardware_capture_text.find("stale_recordings=()")
        stale_preflight = hardware_capture_text.find(
            'stale_recordings+=("$stale_recording")'
        )
        stale_purge = hardware_capture_text.find(
            'fail "retained Level C evidence exists: choose a fresh destination"'
        )
        snapshot_validation = hardware_capture_text.find(
            'safe_snapshot_destination "$evidence_root/$snapshot_name"'
        )
        snapshot_temporary = hardware_capture_text.find(
            'snapshot_temporary_dir="$(mktemp -d "$evidence_root/.linura-snapshot.XXXXXXXX")"'
        )
        snapshot_start = hardware_capture_text.find(
            '> "$snapshot_temporary_dir/virtualization.txt"'
        )
        snapshot_source_check = hardware_capture_text.find(
            'source_checkout_matches || fail "Level C source checkout changed before snapshot publication"'
        )
        snapshot_publish = hardware_capture_text.find(
            'mv -fT -- "$snapshot_temporary_dir/$snapshot_name" "$evidence_root/$snapshot_name"'
        )
        recording_path = hardware_capture_text.find(
            'recording="$TMPDIR/hardware-$fixture_id.mkv"'
        )
        recorder_start = hardware_capture_text.find(
            '"$recorder" start "$recording" "$output_name"'
        )
        capture_state = hardware_capture_text.find(
            'capture_state_dir="$HOME/.local/state/linura/acceptance"'
        )
        capture_lock_helper = hardware_capture_text.find(
            'python3 -u "$source_root/tools/workstation_capture_lock.py" "$capture_lock"'
        )
        capture_lock = hardware_capture_text.find('case "$capture_lock_state" in')
        idle_recorder = hardware_capture_text.find(
            '[[ "$recorder_state" == "inactive" ]]'
        )
        if (
            min(
                capture_state,
                capture_lock_helper,
                capture_lock,
                idle_recorder,
                stale_cleanup,
            )
            < 0
            or "coproc capture_lock_holder {" not in hardware_capture_text
            or "LOCKED) ;;" not in hardware_capture_text
            or 'BUSY) fail "Level C capture already in progress'
            not in hardware_capture_text
            or not (
                capture_state
                < capture_lock_helper
                < capture_lock
                < idle_recorder
                < stale_cleanup
            )
        ):
            failures.append(
                "Level C capture must lock the fixture and reject active recording before stale cleanup"
            )

        # The helper provides the actual no-follow, non-truncating authority
        # boundary. Merely changing the shell syntax without checking this
        # implementation would silently remove its adversarial guarantees.
        capture_lock_tool = root / "tools/workstation_capture_lock.py"
        helper_text = (
            capture_lock_tool.read_text(encoding="utf-8")
            if capture_lock_tool.is_file() and not capture_lock_tool.is_symlink()
            else ""
        )
        for fragment in (
            "os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC",
            "os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC",
            "lock.st_nlink != 1",
            "lock.st_uid != os.geteuid()",
            "directory.st_uid != os.geteuid()",
            "stat.S_IMODE(directory.st_mode) != 0o700",
            "stat.S_IMODE(lock.st_mode) != 0o600",
            "fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)",
            "follow_symlinks=False",
            "(current.st_dev, current.st_ino) != (lock.st_dev, lock.st_ino)",
            "sys.stdin.buffer.read()",
        ):
            if fragment not in helper_text:
                failures.append(
                    f"Level C capture lock helper missing safety boundary: {fragment}"
                )

        if (
            min(stale_cleanup, stale_preflight, stale_purge) < 0
            or not (stale_cleanup < stale_preflight < stale_purge)
            or "stale_recordings=()" not in hardware_capture_text
            or 'stale_recordings+=("$stale_recording")' not in hardware_capture_text
            or 'for stale_recording in "${stale_recordings[@]}"'
            not in hardware_capture_text
            or any(
                fragment not in hardware_capture_text
                for fragment in (
                    '"$evidence_root"/hardware-*.mkv',
                    '"$evidence_root"/hardware-*.metadata.json',
                    '"$evidence_root"/hardware-*.sha256',
                    '[[ ! -d "$stale_recording" ]]',
                )
            )
        ):
            failures.append(
                "Level C capture must preflight and refuse every retained fixture recording and sidecar"
            )

        if (
            min(
                opt_out,
                stale_cleanup,
                stale_purge,
                snapshot_validation,
                snapshot_temporary,
                snapshot_start,
                snapshot_source_check,
                snapshot_publish,
                recording_path,
                recorder_start,
            )
            < 0
            or '[[ ! -L "$destination" ]]' not in hardware_capture_text
            or 'stat -c %h -- "$destination"' not in hardware_capture_text
            or not (
                snapshot_validation
                < stale_cleanup
                < stale_purge
                < snapshot_temporary
                < snapshot_start
                < snapshot_source_check
                < snapshot_publish
                < opt_out
                < recording_path
                < recorder_start
            )
        ):
            failures.append(
                "Level C capture must refuse stale recording evidence before safely publishing a new snapshot"
            )

        if any(
            fragment not in hardware_capture_text
            for fragment in (
                "maximum_duration_seconds",
                'capture_start_seconds="$SECONDS"',
                "SECONDS - capture_start_seconds >= recording_duration_budget",
                "break",
                "sleep 1",
            )
        ):
            failures.append(
                "Level C recording must stop with a bounded margin before its duration limit"
            )

    panel_qualification_path = root / "apps/linura-shell/qualification-panel.qml"
    panel_qualification_text = (
        panel_qualification_path.read_text(encoding="utf-8")
        if panel_qualification_path.is_file()
        and not panel_qualification_path.is_symlink()
        else ""
    )
    for fragment in (
        "function trayOverflowReadinessState(index: int): string",
        "function trayOverflowOpenCount(): int",
        "workstationPanel.trayOverflowReadinessState(0, index)",
        "function focusTrayOverflowButtonControl(): bool",
        "workstationPanel.focusTrayOverflowButtonControl(0)",
        "function trayOverflowEntryReady(index: int): bool",
    ):
        if fragment not in panel_qualification_text:
            failures.append(
                f"workstation tray runtime diagnostic IPC missing: {fragment}"
            )

    if interactive_launcher.is_file():
        interactive_text = interactive_launcher.read_text(encoding="utf-8")
        for fragment in (
            'doctor_args=(doctor --mode interactive --display "$display_backend")',
            'if [[ "$record" -eq 1 ]]; then',
            "doctor_args+=(--record)",
            'python3 "$build_root/tools/workstation_acceptance.py" "${doctor_args[@]}"',
        ):
            if fragment not in interactive_text:
                failures.append(
                    f"interactive workstation launcher missing recorded-run preflight: {fragment}"
                )

    if interactive_launcher.is_file():
        interactive_text = interactive_launcher.read_text(encoding="utf-8")
        copied = interactive_text.find(
            'cp --reflink=auto "$prepared_image" "$vm_image"'
        )
        private_digest = interactive_text.find('copied_sha="$(sha256sum "$vm_image"')
        digest_guard = interactive_text.find(
            '[[ "$copied_sha" == "$prepared_sha" ]] || fail'
        )
        resized = interactive_text.find('qemu-img resize "$vm_image" 16G')
        if min(copied, private_digest, digest_guard, resized) < 0 or not (
            copied < private_digest < digest_guard < resized
        ):
            failures.append(
                "Level B launcher must verify its private substrate copy before resizing or booting"
            )

    if recorder_script.is_file():
        recorder_text = recorder_script.read_text(encoding="utf-8")
        for fragment in (
            "--wait",
            "workstation-recorder.status",
            "workstation recorder did not publish its final exit status",
            "workstation recorder failed while finalizing",
            "--digest-file",
        ):
            if fragment not in recorder_text:
                failures.append(
                    f"workstation recorder missing final-status proof: {fragment}"
                )

    if acceptance_tool.is_file():
        acceptance_source = acceptance_tool.read_text(encoding="utf-8")
        try:
            compile(acceptance_source, str(acceptance_tool), "exec")
        except SyntaxError as error:
            failures.append(f"invalid workstation acceptance helper: {error}")

    if q11_orchestrator.is_file():
        orchestrator_source = q11_orchestrator.read_text(encoding="utf-8")
        try:
            compile(orchestrator_source, str(q11_orchestrator), "exec")
        except SyntaxError as error:
            failures.append(f"invalid Level C Q11 orchestrator: {error}")
        for fragment in (
            'STATE_ARTIFACT_TYPE = "linura-v010-q11-run-state"',
            'FINALIZATION_ARTIFACT_TYPE = "linura-v010-q11-candidate-finalization"',
            "hardware_run_requests(",
            "Q11 run state must live outside the source checkout",
            "Q11 run state path must not contain symlink components",
            "def begin_run(",
            "def record_case(",
            "def finalize_run(",
            "_bundle_tree(bundle)",
            "Q11 bundle path is outside the candidate evidence namespace",
            "while offset < len(data)",
            "validated Q11 candidate is immutable",
            "git",
            "archive",
            "check_v010_workstation_qualification.py",
            '"release_support_promotion": False',
            '"evidence_ready": False',
        ):
            if fragment not in orchestrator_source:
                failures.append(
                    f"Level C Q11 orchestrator missing bounded execution/evidence invariant: {fragment}"
                )
        for forbidden in (
            "eval(",
            "shell=True",
            "os.system(",
            "subprocess.call(",
        ):
            if forbidden in orchestrator_source:
                failures.append(
                    f"Level C Q11 orchestrator contains forbidden generic execution surface: {forbidden}"
                )
    else:
        failures.append("Level C Q11 orchestrator is missing")

    if prepare_substrate_script.is_file():
        prepare_text = prepare_substrate_script.read_text(encoding="utf-8")
        if 'eval "$(' in prepare_text or "shlex.quote" in prepare_text:
            failures.append(
                "substrate builder must load validated data, not executable shell"
            )
        for fragment in (
            "--persistent",
            "--mode automated",
            "--display none",
            'vm_root="$(dirname "$output_image")"',
            'guest_image="$vm_root/substrate-guest.qcow2"',
            'seed_image="$vm_root/substrate-seed.img"',
            "pacman_sync=-Syu",
            "pacman_sync=-Su",
            "pacman $pacman_sync --noconfirm --needed",
            '--ssh-key "$ssh_key" --phase repositories',
            '--ssh-key "$ssh_key" --phase dependencies',
            'python3 "$ARCHIVE_INPUT_VERIFIER" --contract "$ARCHIVE_INPUT_CONTRACT"',
            '--ssh-key "$ssh_key" --work-root "$work_root/archive-package-inputs" --phase acquire',
            '--ssh-key "$ssh_key" --work-root "$work_root/archive-package-inputs" --phase stage',
            '--ssh-key "$ssh_key" --work-root "$work_root/archive-package-inputs" --phase serve',
            "CacheServer = http://127.0.0.1:2290",
            '--acceleration "${VM_ACCELERATION:-tcg}"',
            "-o ExitOnForwardFailure=yes",
            '-N -R "127.0.0.1:2290:127.0.0.1:$package_cache_port"',
            'kill -- "-$package_cache_pid"',
            "No cache transport configuration enters the sanitized prepared image",
            'for name in ("archive_input_verifier", "archive_input_contract"):',
            'evidence["archive_input_environment_sha256"] = hashlib.sha256(',
            "timeout --signal=TERM --kill-after=10s 720",
            "--disable-download-timeout -- $RUNTIME_PACKAGES",
            "for attempt in 1 2 3",
            "prepared substrate package installation failed after 3 bounded attempts",
            "substrate contract rejected before data loading",
            "unsafe substrate package declaration",
            "read -r BASE_IMAGE_URL_CONTRACT",
            "cloud-init clean --logs --seed",
            "test ! -e /opt/linura-source",
            "test ! -e /usr/bin/linurad",
            "rm -f /home/linura/.ssh/authorized_keys",
            "rm -f /etc/ssh/ssh_host_*",
            "truncate -s 0 /etc/machine-id",
            "qemu-img convert",
            '"contains_linura_source": False',
            '"contains_linura_build_outputs": False',
            '"qualification_evidence": False',
            '"release_support_promotion": False',
        ):
            if fragment not in prepare_text:
                failures.append(
                    f"prepared substrate builder missing fail-closed invariant: {fragment}"
                )

    if verify_substrate_script.is_file():
        verify_text = verify_substrate_script.read_text(encoding="utf-8")
        for fragment in (
            "prepared substrate contract digest mismatch",
            "prepared substrate builder digest mismatch",
            "prepared substrate image digest mismatch",
            '("contains_linura_source", False)',
            '("contains_linura_build_outputs", False)',
            '("qualification_evidence", False)',
            '("release_support_promotion", False)',
        ):
            if fragment not in verify_text:
                failures.append(
                    f"prepared substrate verifier missing invariant: {fragment}"
                )

    if vm_launcher.is_file():
        launcher_text = vm_launcher.read_text(encoding="utf-8")
        for fragment in (
            "--persistent",
            "snapshot_args=(-snapshot)",
            "snapshot_args=()",
            '"${snapshot_args[@]}"',
            'mode="automated"',
            'display_backend="none"',
            "interactive:gtk)",
            "interactive:vnc)",
            "automated:none)",
            "display_args=(-display none)",
            "s21-display:dbus)",
            '[[ "$acceleration" == kvm && -n "$qmp_socket" && "$persistent" -eq 0 &&',
            '"$memory" == 6144 && "$cpus" == 4 ]]',
            "qemu=/usr/bin/qemu-system-x86_64",
            'timeout --kill-after=1s 2s "$qemu" -display help',
            'if [[ "$mode" != s21-display && -n "$display_bus_socket" ]]; then',
            '"$source_root/qualification/v010/session-security/display_console.py"',
            'check-socket "$display_bus_socket"',
            'display_args=(-display "dbus,addr=unix:path=$display_bus_socket,gl=off")',
            "x-pcie-pm-no-soft-reset=on,max_outputs=2)",
            '"${gpu_args[@]}"',
            "gpu_args=(-device virtio-gpu-pci,id=linura-qualification-gpu,bus=linura-qualification-gpu-port,addr=0x0,x-pcie-pm-no-soft-reset=on)",
            "display_args=(-display gtk,gl=off,show-cursor=on)",
            '-vnc "127.0.0.1:$vnc_display"',
            '"${display_args[@]}"',
        ):
            if fragment not in launcher_text:
                failures.append(
                    f"shell runtime VM launcher missing bounded persistence contract: {fragment}"
                )

    if run_script.is_file():
        run_text = run_script.read_text(encoding="utf-8")
        if run_text.count('"$workstation_recorder" stop "$workstation_recording"') < 2:
            failures.append(
                "shell runtime recorder must finalize on both success and cleanup paths"
            )
        for case_id in EXPECTED_CASES:
            if f'pass_case "{case_id}"' not in run_text:
                failures.append(
                    f"runtime protocol does not positively record required case: {case_id}"
                )
        if (
            'effectSnapshot 2>/dev/null)" == "ready|63|verified"' not in run_text
            or "function effectSnapshot(): string"
            not in (
                root / "apps/linura-shell/qualification-quick-settings.qml"
            ).read_text(encoding="utf-8")
        ):
            failures.append(
                "runtime protocol must use one atomic Quick Settings verified-effect snapshot"
            )
        if "wtype -P space" in run_text:
            failures.append(
                "native tray activation must use one press-release without a held key"
            )
        for marker in (
            'coproc NATIVE_INPUT { exec "$native_keyboard"',
            'native_input_send "$panel_tray_input_mode"',
            'wait_until "workstation tray opener settled native keyboard focus" panel_tray_opener_focus_ready',
            'python3 "$source_root/tools/verify_tray_keyboard.py"',
            'python3 "$source_root/tools/verify_tray_keyboard.py" holding',
            '"$native_input_receipt" "$panel_tray_snapshot_held"',
            "panel_tray_open_by_keyboard hold",
            'wait_until "workstation tray observed held-key repeats" panel_tray_held_key_ready',
            "native_input_send release",
            "native_input_send escape",
            'wait "$native_input_pid" || fail',
            '"$evidence_root/tray-keyboard-behavior.jsonl"',
        ):
            if marker not in run_text:
                failures.append(
                    f"native tray behavioral qualification missing {marker}"
                )
        for marker in (
            "from tools.verify_tray_keyboard import verify_retained",
            "verify_retained(tray_keyboard_behavior, native_keyboard_events, native_keyboard_digest)",
            "tests.tooling.test_native_keyboard",
            "artifact-name: linura-v010-shell-runtime-${{ inputs.source_sha || github.sha }}-attempt-${{ github.run_attempt }}",
        ):
            if marker not in workflow + (
                root / ".github/workflows/v010-qualification.yml"
            ).read_text(encoding="utf-8"):
                failures.append(f"native tray evidence gate missing {marker}")
        if run_text.count("SELECT count(*) FROM transient_effect_audit") != 4:
            failures.append(
                "runtime protocol must retain all four durable-audit count checkpoints "
                "(before/after verified effect and before/after precondition-drift rejection)"
            )
        if run_text.count("quick-settings-session1-failure.txt") != 2:
            failures.append(
                "runtime protocol must retain both write/read references for Session1 failure diagnostics"
            )
        draft_wait = "quick_settings_bind_draft() {"
        draft_attempt = "checked_quick_settings_call linura.quick-settings-qualification beginDraft 2>/dev/null"
        draft_accept = "if quick_settings_bind_draft; then"
        authority_probe = '[[ "$(checked_quick_settings_call linura.quick-settings-qualification authority)" == "native-api" ]]'
        audit_baseline = "audit_count_before=\"$(sqlite3 \"$audio_audit\" 'SELECT count(*) FROM transient_effect_audit;' 2>/dev/null || printf '0')\""
        draft_wait_index = run_text.find(draft_wait)
        draft_attempt_index = run_text.find(draft_attempt)
        draft_accept_index = run_text.find(draft_accept)
        authority_index = run_text.find(authority_probe)
        audit_index = run_text.find(audit_baseline)
        open_index = run_text.find(
            "checked_quick_settings_call linura.quick-settings-qualification openSettings"
        )
        if (
            draft_wait_index < 0
            or draft_attempt_index < 0
            or draft_accept_index < 0
            or authority_index < 0
            or draft_wait_index > draft_attempt_index
            or draft_attempt_index > draft_accept_index
            or draft_accept_index > authority_index
        ):
            failures.append(
                "runtime protocol must atomically acquire the Quick Settings draft before post-bind evidence reads"
            )
        if "quick_settings_ready()" in run_text:
            failures.append(
                "runtime protocol must not split Quick Settings readiness and draft binding across separate IPC calls"
            )
        if "quick_settings_ready_for_drift()" in run_text:
            failures.append(
                "precondition-drift qualification must retry atomic draft binding instead of splitting readiness from beginDraft"
            )
        if audit_index < 0 or open_index < 0 or audit_index > open_index:
            failures.append(
                "runtime protocol must capture the transient-audit baseline before opening Quick Settings"
            )
        fixture_isolation_sequence = (
            'pass_case "workstation-panel-entrypoints"',
            "systemctl --user stop linura-panel-qualification.service",
            "systemctl --user start linura-palette-qualification.service",
            'pass_case "palette-session-generation-isolation"',
            "systemctl --user stop linura-palette-qualification.service",
            "systemctl --user start linura-quick-settings-qualification.service",
        )
        fixture_isolation_position = -1
        fixture_isolation_valid = True
        for fragment in fixture_isolation_sequence:
            fixture_isolation_position = run_text.find(
                fragment,
                fixture_isolation_position + 1,
            )
            if fixture_isolation_position < 0:
                fixture_isolation_valid = False
                break
        if not fixture_isolation_valid:
            failures.append(
                "runtime protocol must stop completed UI qualification fixtures before starting the next surface"
            )
        if "systemctl --user is-inactive" in run_text:
            failures.append(
                "runtime protocol must use a supported exact inactive-state probe for fixture teardown"
            )
        if "pw-cli create-node adapter" in run_text:
            failures.append(
                "runtime PipeWire fixture must be daemon-owned declarative context.objects, not pw-cli create-node"
            )
        fixture_index = run_text.find("context.objects = [")
        pipewire_start_index = run_text.find("systemctl --user start pipewire.service")
        if (
            fixture_index < 0
            or pipewire_start_index < 0
            or fixture_index > pipewire_start_index
        ):
            failures.append(
                "runtime PipeWire fixture config must be installed before PipeWire starts"
            )
        for fragment in (
            "systemctl --user restart linura-shell-qualification.service",
            'command -v systemctl >/dev/null || fail "systemctl is missing"',
            "systemctl --version",
            "user_unit_inactive() {",
            'systemctl --user show --property=ActiveState --value "$unit"',
            'shell_root="$source_root/apps/linura-shell"',
            'controller_config="$shell_root/qualification-controller.qml"',
            'palette_config="$shell_root/qualification-palette.qml"',
            'quick_settings_config="$shell_root/qualification-quick-settings.qml"',
            'source_sha="${3:-}"',
            'workstation_recorder="$source_root/qualification/v010/workstation-acceptance/record-session.sh"',
            'workstation_recording="$evidence_root/workstation-runtime.mkv"',
            'command -v wf-recorder >/dev/null || fail "wf-recorder is missing"',
            '[[ -x "$native_keyboard" && ! -L "$native_keyboard" ]]',
            'command -v ffprobe >/dev/null || fail "ffprobe is missing"',
            '"$workstation_recorder" start "$workstation_recording"',
            '"$workstation_recorder" stop "$workstation_recording"',
            'pass_case "workstation-visual-recording"',
            "wait_for_ipc_target()",
            'fail "$service_name exited before publishing $target"',
            "ExitType --value",
            "app.slice",
            "kill -0",
            "generation_two > generation_one",
            "hyprctl monitors -j",
            "hyprland_ipc_deadline=$((SECONDS + 45))",
            "while (( SECONDS < hyprland_ipc_deadline )); do",
            "systemctl --user is-active --quiet linura-hyprland-qualification.service",
            'fail "Hyprland exited before IPC became responsive"',
            'fail "Hyprland IPC readiness deadline exceeded"',
            "systemctl is-active --quiet seatd.service",
            "ui_module_dir=/usr/local/lib/qt6/qml/org/linura/UI",
            'ui_plugin="$ui_module_dir/liblinura-uiplugin.so"',
            'ui_backing="$ui_module_dir/liblinura-ui.so"',
            'ui_linkage_file="$evidence_root/ui-module-linkage.txt"',
            'ldd "$ui_plugin" > "$ui_linkage_file"',
            "Linura UI QML plugin has unresolved installed dependencies",
            "Linura UI QML plugin did not resolve its backing library from the module directory",
            "bridge_module_dir=/usr/local/lib/qt6/qml/org/linura/ShellBridge",
            'bridge_linkage_file="$evidence_root/bridge-module-linkage.txt"',
            'ldd "$bridge_plugin" > "$bridge_linkage_file"',
            "Linura ShellBridge QML plugin has unresolved installed dependencies",
            "Linura ShellBridge QML plugin did not resolve its backing library from the module directory",
            'seat_group="$(stat -c \'%G\' "$seat_socket")"',
            'qualification_gpu_pci_bdf="0000:01:00.0"',
            'qualification_gpu_vendor_id="0x1af4"',
            'qualification_gpu_device_id="0x1050"',
            '[[ "$card_name" =~ ^card[0-9]+$ ]] || continue',
            '[[ "${#drm_cards[@]}" -eq 1 ]]',
            'qualification_bdf="$(basename "$qualification_device")"',
            '[[ "$qualification_bdf" == "$qualification_gpu_pci_bdf" ]]',
            '[[ "$qualification_vendor" == "$qualification_gpu_vendor_id" ]]',
            '[[ "$qualification_device_id" == "$qualification_gpu_device_id" ]]',
            'gpu_pm_evidence="$evidence_root/gpu-power-management.txt"',
            'cat "$gpu_pm_evidence"',
            "sudo -n /usr/bin/timeout --kill-after=1 2 /usr/bin/python3 -I -S",
            '"$source_root/qualification/v010/shell-runtime/check-gpu-pm.py"',
            'fail "qualification GPU suspend preservation is unavailable"',
            "LIBSEAT_BACKEND=seatd",
            'AQ_DRM_DEVICES="$virtio_drm"',
            "export QT_QUICK_BACKEND=software",
            'qt_quick_rendering_file="$evidence_root/qt-quick-rendering.env"',
            'systemctl --user show "$service_name" -p Environment --value',
            'fail "$service_name did not retain the qualification-only Qt Quick software backend"',
            "checked_palette_call()",
            'fail "palette IPC call failed with status $status: $*"',
            "panel_window_ready() {",
            '[[ "$(checked_panel_call linura.panel-qualification panelWindowCount 2>/dev/null)" == "$panel_screen_count" ]]',
            'panel_window_count="$(checked_panel_call linura.panel-qualification panelWindowCount)"',
            'panel_window_width="$(checked_panel_call linura.panel-qualification panelWindowWidth 0)"',
            'panel_window_height="$(checked_panel_call linura.panel-qualification panelWindowHeight 0)"',
            'panel_screen_width="$(checked_panel_call linura.panel-qualification panelScreenWidth 0)"',
            'panel_exclusive_zone="$(checked_panel_call linura.panel-qualification panelExclusiveZone 0)"',
            'panel_screen_matches="$(checked_panel_call linura.panel-qualification panelScreenMatches 0)"',
            'panel_exclusion_normal="$(checked_panel_call linura.panel-qualification panelExclusionNormal 0)"',
            'panel_anchors_valid="$(checked_panel_call linura.panel-qualification panelAnchorsValid 0)"',
            "panelScreenMatches 0",
            "panelWindowWidth 0",
            "panelWindowHeight 0",
            "panelScreenWidth 0",
            "panelExclusiveZone 0",
            "panelExclusionNormal 0",
            "panelAnchorsValid 0",
            "focusPanelControl",
            "panelKeyboardEntryFocused",
            "panelKeyboardNavigationActive",
            "statusTimeText",
            "statusDateText",
            "statusTimestampMs",
            "statusTimeRendered",
            "trayItemCount",
            "trayOverflowCount",
            "activateTrayInlineControl",
            "focusTrayOverflowButtonControl",
            "panel_tray_open_by_keyboard",
            "cancelTrayOverflowControl",
            "trayOverflowVisible",
            "trayOverflowButtonFocused",
            "trayOverflowEntryReady",
            "trayOverflowReadinessState",
            "activateTrayOverflowControl",
            "trayPrimaryCount",
            "trayMenuCount",
            "activateCommandPaletteControl",
            "activateQuickSettingsControl",
            "activateControlCenterControl",
            "activateWorkspaceControl",
            "bind = SUPER CTRL, P, global, linura:workstationPanel",
            "bind = SUPER CTRL, S, global, linura:quickSettings",
            "bind = SUPER, SPACE, global, linura:commandPalette",
            'panel_shortcuts="$evidence_root/workstation-panel-shortcuts.json"',
            'hyprctl binds -j > "$panel_shortcuts"',
            "hyprctl dispatch global linura:workstationPanel >/dev/null",
            'panel_global_shortcuts_bound="true"',
            'panel_keyboard_focus_entered="true"',
            "panel_keyboard_focus_ready() {",
            '[[ "$(checked_panel_call linura.panel-qualification panelKeyboardEntryFocused 2>/dev/null)" == "true" ]]',
            'wait_until "workstation panel compositor global-shortcut focus entry" panel_keyboard_focus_ready',
            'panel_keyboard_entry_focused="$(checked_panel_call linura.panel-qualification panelKeyboardEntryFocused)"',
            '[[ "$panel_keyboard_entry_focused" == "true" ]]',
            "printf 'keyboard_entry_focused=%s\\n' \"$panel_keyboard_entry_focused\"",
            'panel_status_time="$(checked_panel_call linura.panel-qualification statusTimeText)"',
            'panel_status_timestamp_before="$(checked_panel_call linura.panel-qualification statusTimestampMs)"',
            'wait_until "workstation status clock advancement" panel_status_advanced',
            'panel_tray_inline_activated="$(checked_panel_call linura.panel-qualification activateTrayInlineControl 0)"',
            'panel_tray_inline_menu_activated="$(checked_panel_call linura.panel-qualification activateTrayInlineControl 1)"',
            'panel_tray_menu_requests="$(checked_panel_call linura.panel-qualification trayMenuCount)"',
            'panel_tray_overflow_opened="$(checked_panel_call linura.panel-qualification trayOverflowVisible)"',
            "panel_tray_open_by_keyboard() {",
            'native_input_send "$panel_tray_input_mode"',
            "trayOverflowOpenCount",
            "panel_tray_overflow_opened_by_key",
            "count == panel_tray_open_count_before + 1",
            'wait_until "workstation tray parent native keyboard focus" panel_keyboard_focus_ready',
            'wait_until "workstation tray reopen cycle $panel_tray_cycle parent native keyboard focus" panel_keyboard_focus_ready',
            'wait_until "workstation tray overflow visibility after keyboard handoff" panel_tray_overflow_visible',
            'wait_until "initial workstation tray overflow keyboard focus" panel_tray_overflow_initial_ready',
            'fail "workstation tray overflow did not remain visible after keyboard handoff"',
            'panel_tray_cancelled="$(checked_panel_call linura.panel-qualification cancelTrayOverflowControl)"',
            'wait_until "workstation tray overflow keyboard-session restoration" panel_tray_keyboard_focus_restored',
            'wait_until "reopened workstation tray overflow delegate readiness" panel_tray_overflow_entry_ready',
            "for panel_tray_cycle in 1 2 3; do",
            "workstation tray reopen cycle $panel_tray_cycle did not retain delegate keyboard focus",
            '[[ "$(checked_panel_call linura.panel-qualification trayOverflowEntryReady 4)" == "true" ]]',
            'panel_tray_overflow_activated="$(checked_panel_call linura.panel-qualification activateTrayOverflowControl 4)"',
            "printf 'status_timestamp_after=%s\\n' \"$panel_status_timestamp_after\"",
            "printf 'tray_primary_requests=%s\\n' \"$panel_tray_primary_requests\"",
            "printf 'tray_menu_requests=%s\\n' \"$panel_tray_menu_requests\"",
            'panel_command_palette_activated="$(checked_panel_call linura.panel-qualification activateCommandPaletteControl)"',
            'panel_quick_settings_activated="$(checked_panel_call linura.panel-qualification activateQuickSettingsControl)"',
            'panel_control_center_activated="$(checked_panel_call linura.panel-qualification activateControlCenterControl)"',
            'panel_workspace_control_activated="$(checked_panel_call linura.panel-qualification activateWorkspaceControl "$first_workspace_id")"',
            'wait_until "instantiated workstation panel geometry and exclusion" panel_window_ready',
            'panel_hyprland_monitors="$evidence_root/workstation-panel-monitors.json"',
            'hyprctl monitors -j > "$panel_hyprland_monitors"',
            "Hyprland monitor JSON serializes reserved as [left, top, right, bottom]",
            "ok = values == [0, 56, 0, 0]",
            '[[ "$panel_compositor_reserve" == "true" ]]',
            "checked_quick_settings_call()",
            'fail "Quick Settings IPC call failed with status $status: $*"',
            "quick_settings_bind_draft() {",
            "checked_quick_settings_call linura.quick-settings-qualification beginDraft 2>/dev/null",
            "if quick_settings_bind_draft; then",
            "checked_quick_settings_call linura.quick-settings-qualification canCommitDraft",
            'pipewire_fixture_config="$pipewire_fixture_dir/90-linura-qualification-sink.conf"',
            "context.objects = [",
            "factory = adapter",
            "factory.name = support.null-audio-sink",
            "node.name = linura-qualification-sink",
            'node.description = "Linura Qualification Sink"',
            "media.class = Audio/Sink",
            "object.linger = true",
            "audio.position = [ FL FR ]",
            "monitor.channel-volumes = true",
            "monitor.passthrough = true",
            "adapter.auto-port-config = {",
            "mode = dsp",
            "monitor = true",
            "position = preserve",
            "node.param.Props = {",
            "mute = false",
            "channelVolumes = [ 0.064 0.064 ]",
            'chmod 0600 "$pipewire_fixture_config"',
            'cp "$pipewire_fixture_config" "$evidence_root/pipewire-fixture-create.txt"',
            "systemctl --user start pipewire.service",
            "systemctl --user start wireplumber.service",
            'command -v pw-dump >/dev/null || fail "pw-dump is missing"',
            "pipewire_fixture_identity()",
            "pw-dump | python3 -c",
            'pw-cli set-param "$qualification_sink_id" Props',
            "pipewire_fixture_props_ready()",
            'pw-cli enum-params "$qualification_sink_id" Props > "$evidence_root/pipewire-fixture-props.txt"',
            "wireplumber_fixture_mixer_ready()",
            'wpctl get-volume "$qualification_sink_id"',
            'fail "production audio helper identity does not match the PipeWire fixture identity"',
            '} > "$evidence_root/pipewire-fixture-diagnostics.txt" 2>&1',
            'cat "$evidence_root/pipewire-fixture-diagnostics.txt" >&2',
            "pw-cli ls Node",
            "pipewire-fixture-props.txt",
            "pipewire-snapshot-initial.txt",
            "quick-settings-audio-fixture.txt",
            'wpctl set-default "$qualification_sink_id"',
            '/usr/bin/wpexec "$audio_helper"',
            "systemctl --user start linurad.service",
            "busctl --user status org.linura.Control1",
            "operation:audio.output.set-session-volume",
            "audio:session:output:$qualification_sink_id",
            "SELECT count(*) FROM transient_effect_audit",
            '[[ "$audit_mode" == "600" ]]',
            '[[ "$audit_links" == "1" ]]',
            "PRAGMA application_id;",
            "PRAGMA user_version;",
            '[[ "$audit_application_id" == "1280201810" ]]',
            '[[ "$audit_user_version" == "1" ]]',
            '[[ "${audit_journal_mode,,}" == "wal" ]]',
            '[[ "$audit_synchronous" == "2" ]]',
            '[[ "$audit_quick_check" == "ok" ]]',
            "sqlite_schema",
            '[[ "$audit_table_sql" == *"STRICT"* ]]',
            'audit_wal="${audio_audit}-wal"',
            "(( audit_wal_size <= 16777216 ))",
            '$audit_disposition" == "verified"',
            "quick_settings_effect_deadline=$((SECONDS + 30))",
            "quick-settings-session1-failure.txt",
            "'-- transient audit --'",
            "SELECT rowid,request_id,resource,disposition,failure_code,pre_effect_evidence_id,post_effect_evidence_id FROM transient_effect_audit ORDER BY rowid DESC LIMIT 3;",
            "quick_settings_bind_drift_draft() {",
            'wait_until "bound fresh Quick Settings precondition-drift draft" quick_settings_bind_drift_draft',
            '[[ "$(checked_quick_settings_call linura.quick-settings-qualification canCommitDraft 2>/dev/null)" == "true" ]]',
            "Quick Settings precondition-drift draft did not bind authoritative volume 63",
            'pass_case "quick-settings-precondition-drift-rejection"',
            'pass_case "quick-settings-service-loss-fail-closed"',
            "quick_settings_recovered() {",
            'wait_until "Quick Settings recovery after linurad restart" quick_settings_recovered',
            'pass_case "quick-settings-restart-recovery"',
            "seat-drm-preflight.txt",
            "pacman -Q systemd " + " ".join(EXPECTED_RUNTIME_PACKAGES),
            "package-versions.txt",
        ):
            if fragment not in run_text:
                failures.append(
                    f"runtime protocol missing externally observable proof: {fragment}"
                )

    if run_script.is_file():
        for request, readiness, opening in (
            (
                'panel_tray_focus_reentered="$(checked_panel_call linura.panel-qualification focusPanelControl)"',
                'wait_until "workstation tray parent native keyboard focus" panel_keyboard_focus_ready',
                "panel_tray_open_by_keyboard\npanel_tray_overflow_visible() {",
            ),
            (
                "for panel_tray_cycle in 1 2 3; do",
                'wait_until "workstation tray reopen cycle $panel_tray_cycle parent native keyboard focus" panel_keyboard_focus_ready',
                '    panel_tray_open_by_keyboard\n    wait_until "workstation tray reopen cycle $panel_tray_cycle visibility"',
            ),
        ):
            stages = [
                run_text.find(fragment) for fragment in (request, readiness, opening)
            ]
            if min(stages) < 0 or not stages[0] < stages[1] < stages[2]:
                failures.append(
                    "tray keyboard opening must wait for parent native focus after requesting it"
                )

        mixer_readiness_contract = """wireplumber_fixture_mixer_ready() {
    wpctl get-volume "$qualification_sink_id" >/dev/null 2>&1
}
wait_until "WirePlumber mixer state for qualification sink" wireplumber_fixture_mixer_ready
"""
        if mixer_readiness_contract not in run_text:
            failures.append(
                "WirePlumber mixer readiness must call wpctl get-volume on the exact qualification sink"
            )

        diagnostics_redirect = (
            '} > "$evidence_root/pipewire-fixture-diagnostics.txt" 2>&1'
        )
        if run_text.count(diagnostics_redirect) != 2:
            failures.append(
                "both PipeWire fixture failure paths must retain pipewire-fixture-diagnostics.txt"
            )

        if "wpctl set-volume" in run_text:
            failures.append(
                "qualification runtime must not use wpctl set-volume for the qualified product effect"
            )
        native_identity = run_text.find("pipewire_fixture_identity()")
        helper_observation = run_text.find("audio_snapshot()")
        props_establish = run_text.find(
            'pw-cli set-param "$qualification_sink_id" Props'
        )
        mixer_ready = run_text.find("wireplumber_fixture_mixer_ready()")
        if min(native_identity, helper_observation, props_establish, mixer_ready) < 0:
            failures.append(
                "qualification runtime is missing ordered PipeWire fixture readiness stages"
            )
        elif not (native_identity < props_establish < mixer_ready < helper_observation):
            failures.append(
                "qualification runtime must establish native identity, Props and mixer readiness before production helper observation"
            )

    if vm_launcher.is_file():
        launcher_text = vm_launcher.read_text(encoding="utf-8")
        for fragment in (
            "q35,accel=$acceleration",
            'acceleration="tcg"',
            "--acceleration)",
            '[[ "$acceleration" == tcg || "$acceleration" == kvm ]]',
            "[[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]",
            "-vga none",
            "-device pcie-root-port,id=linura-qualification-gpu-port,bus=pcie.0,addr=0x2,chassis=1",
            "-device virtio-gpu-pci,id=linura-qualification-gpu,bus=linura-qualification-gpu-port,addr=0x0,x-pcie-pm-no-soft-reset=on",
            "readonly=on",
            "-snapshot",
            "hostfwd=tcp:127.0.0.1:$ssh_port-:22",
            "--nic-mac)",
            "mac=$nic_mac",
            "--mode)",
            "--display)",
            "--vnc-display)",
            "interactive:gtk)",
            "interactive:vnc)",
            "ssh_port >= 1 && ssh_port <= 65535",
            "memory >= 1024 && memory <= 65536",
            "cpus >= 1 && cpus <= 64",
        ):
            if fragment not in launcher_text:
                failures.append(
                    f"shell runtime VM launcher missing bounded graphical VM contract: {fragment}"
                )

    if recorder_script.is_file():
        recorder_text = recorder_script.read_text(encoding="utf-8")
        for fragment in (
            "/usr/bin/wf-recorder",
            "-c ffv1",
            "systemd-run --user",
            "--signal=INT",
            "workstation recorder exited before requested stop",
            "verify-recording",
            "LINURA_SOURCE_SHA",
            "/tmp/linura-shell-runtime/evidence/*.mkv",
        ):
            if fragment not in recorder_text:
                failures.append(
                    f"workstation recorder missing bounded recording contract: {fragment}"
                )

    if live_session_script.is_file():
        live_text = live_session_script.read_text(encoding="utf-8")
        for fragment in (
            "recording_started=0",
            "trap cleanup EXIT",
            "trap 'exit 0' INT TERM",
            '"$recorder" stop "$recording_path"',
            "cleanup_status",
            "interactive Hyprland session exited unexpectedly",
            "Linura Shell exited during interactive acceptance",
            "linurad exited during interactive acceptance",
            "interactive recorder exited before requested stop",
        ):
            if fragment not in live_text:
                failures.append(
                    f"interactive live session missing recorder lifecycle invariant: {fragment}"
                )

    if interactive_launcher.is_file():
        interactive_text = interactive_launcher.read_text(encoding="utf-8")
        for fragment in (
            "verify-substrate.py",
            "rev-parse --is-inside-work-tree",
            "status --porcelain=v1 --untracked-files=all",
            "ssh_port >= 1 && ssh_port <= 65535",
            "--mode interactive",
            '--display "$display_backend"',
            "provision-shell-runtime.sh",
            "run-live-session.sh",
            'git -C "$source_root" archive --format=tar.gz --output="$source_archive" "$source_sha"',
            'tar -xzf "$source_archive" -C "$build_root"',
            '--values "$build_root/tools/codex/versions.env"',
            "read -r ACTIONLINT_SHA256",
            'cargo +"$RUST_VERSION" build --workspace --release --locked --target "$release_target"',
            'RUSTFLAGS="--remap-path-prefix=$build_root=/workspace"',
            'linurad_binary="$build_root/target/$release_target/release/linurad"',
            "installed linurad differs from the exact-source local build",
            "interactive recording guest metadata differs from host verification",
            "sha256sum --check --strict",
            "LINURA_SOURCE_SHA=$source_sha",
        ):
            if fragment not in interactive_text:
                failures.append(
                    f"interactive workstation launcher missing exact-source invariant: {fragment}"
                )
        if "--linurad)" in interactive_text:
            failures.append(
                "interactive workstation launcher must not accept a caller-supplied authority binary"
            )

    if hardware_capture_script.is_file():
        hardware_text = hardware_capture_script.read_text(encoding="utf-8")
        for fragment in (
            "Level C evidence requires a fully clean exact-source checkout",
            "status --porcelain=v1 --untracked-files=all",
            "Level C evidence root must not be a symlink",
            "HYPRLAND_INSTANCE_SIGNATURE",
            "hardware-session.txt",
            "trap 'exit 0' INT TERM",
            'evidence_basename="hardware-$fixture_id"',
            "Level C recorder exited before requested stop",
            "record-session.sh",
        ):
            if fragment not in hardware_text:
                failures.append(
                    f"hardware workstation capture missing maintained-hardware invariant: {fragment}"
                )

    if "tools/vm.py" in workflow:
        failures.append(
            "shell runtime workflow must not modify or depend on the shared disposable VM harness"
        )

    return failures


def main(argv: list[str]) -> int:
    root = Path(argv[1]).resolve() if len(argv) > 1 else ROOT
    failures = validate(root)
    if failures:
        for failure in failures:
            print(f"ERROR: {failure}", file=sys.stderr)
        return 1
    print("v0.10 shell runtime qualification contract checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
