from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ToolingTests(unittest.TestCase):
    def run_tool(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            args, cwd=ROOT, text=True, capture_output=True, check=False
        )

    def test_asset_validation(self) -> None:
        result = self.run_tool("python3", "scripts/validate_assets.py")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_acceptance_scenarios_are_discoverable(self) -> None:
        result = self.run_tool("python3", "tools/acceptance.py", "list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("security-baseline", result.stdout)
        self.assertIn("recovery-native-path", result.stdout)
        self.assertIn("authoritative-observation", result.stdout)
        self.assertIn("control1-plan-preview", result.stdout)

    def test_acceptance_scenario_commands_are_valid_bash(self) -> None:
        scenario_ids: set[str] = set()
        for path in sorted((ROOT / "tests/acceptance").glob("*.json")):
            scenario = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(scenario.get("schema_version"), 1, path)
            scenario_id = scenario.get("id")
            self.assertIsInstance(scenario_id, str, path)
            assert isinstance(scenario_id, str)
            self.assertTrue(scenario_id, path)
            self.assertNotIn(
                scenario_id, scenario_ids, f"duplicate scenario id: {scenario_id}"
            )
            scenario_ids.add(scenario_id)

            steps = scenario.get("steps")
            self.assertIsInstance(steps, list, path)
            assert isinstance(steps, list)
            self.assertTrue(steps, path)
            step_names: set[str] = set()
            for step in steps:
                self.assertIsInstance(step, dict, path)
                assert isinstance(step, dict)
                self.assertEqual(set(step), {"name", "command"}, path)
                name = step.get("name")
                command = step.get("command")
                self.assertIsInstance(name, str, path)
                self.assertIsInstance(command, str, path)
                assert isinstance(name, str)
                assert isinstance(command, str)
                self.assertTrue(name, path)
                self.assertTrue(command, path)
                self.assertNotIn(
                    name, step_names, f"duplicate step name in {scenario_id}: {name}"
                )
                step_names.add(name)

                result = self.run_tool("bash", "-n", "-c", command)
                self.assertEqual(
                    result.returncode,
                    0,
                    f"invalid bash in {path.name}:{name}: {result.stderr}",
                )

    def test_vm_plan_is_available_without_qemu(self) -> None:
        result = self.run_tool(
            "python3", "tools/vm.py", "plan", "--image", "/tmp/linura.qcow2"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("qemu-system-x86_64", result.stdout)
        self.assertIn("linura.qcow2", result.stdout)

    def test_vm_plan_supports_read_only_cloud_init_seed(self) -> None:
        result = self.run_tool(
            "python3",
            "tools/vm.py",
            "plan",
            "--image",
            "/tmp/linura.qcow2",
            "--seed",
            "/tmp/linura-seed.img",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("linura-seed.img", result.stdout)
        self.assertIn("readonly=on", result.stdout)
        self.assertIn("-snapshot", result.stdout)

    def test_vm_plan_can_force_tcg_without_kvm(self) -> None:
        result = self.run_tool(
            "python3",
            "tools/vm.py",
            "plan",
            "--image",
            "/tmp/linura.qcow2",
            "--accel",
            "tcg",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("q35,accel=tcg", result.stdout)
        self.assertIn("-cpu max", result.stdout)

    def test_vm_plan_can_forward_to_a_dedicated_guest_ssh_port(self) -> None:
        result = self.run_tool(
            "python3",
            "tools/vm.py",
            "plan",
            "--image",
            "/tmp/linura.qcow2",
            "--ssh-port",
            "2224",
            "--ssh-guest-port",
            "2222",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("hostfwd=tcp:127.0.0.1:2224-:2222", result.stdout)

    def test_vm_acceptance_uses_pinned_released_base_image(self) -> None:
        workflow = (ROOT / ".github/workflows/vm-acceptance.yml").read_text(
            encoding="utf-8"
        )
        url_match = re.search(
            r"^\s*BASE_IMAGE_URL:\s*(\S+)\s*$", workflow, re.MULTILINE
        )
        digest_match = re.search(
            r"^\s*BASE_IMAGE_SHA256:\s*([0-9a-f]+)\s*$", workflow, re.MULTILINE
        )
        self.assertIsNotNone(url_match)
        self.assertIsNotNone(digest_match)
        assert url_match is not None
        assert digest_match is not None
        self.assertRegex(
            url_match.group(1),
            r"^https://cloud-images\.ubuntu\.com/releases/noble/release-[0-9]{8}/ubuntu-24\.04-server-cloudimg-amd64\.img$",
        )
        self.assertEqual(len(digest_match.group(1)), 64)
        self.assertNotIn("/current/", url_match.group(1))
        self.assertIn("sha256sum --check --strict", workflow)
        self.assertIn("cloud-localds", workflow)
        self.assertIn(
            "cargo build --release --locked -p linurad -p linuractl", workflow
        )
        self.assertIn("VM-ACCEPTANCE-EVIDENCE.json", workflow)

    def test_ubuntu_vm_image_acquisition_is_shared_and_fail_closed(self) -> None:
        mirror = (
            "https://mirror.kairun.jp/ubuntu-cloud-images/server/releases/releases/noble/"
            "release-20260725/ubuntu-24.04-server-cloudimg-amd64.img"
        )
        digest = "d1940f7d69d343355e183dff1e08a59852d32e7309baa7a4bad8365b11b005ac"
        action = (ROOT / ".github/actions/verified-ubuntu-image/action.yml").read_text()
        self.assertIn(f'test "$BASE_IMAGE_DOWNLOAD_URL" = "{mirror}"', action)
        for name in (
            "vm-acceptance",
            "v04-durability-vm",
            "v04-enospc-recovery-vm",
            "v05-executor-verifier-vm",
            "v06-managed-lifecycle-vm",
            "v09-adversarial-security",
        ):
            with self.subTest(workflow=name):
                text = (ROOT / f".github/workflows/{name}.yml").read_text()
                upstream = (
                    "https://cloud-images.ubuntu.com/releases/noble/release-20260725/"
                    "ubuntu-24.04-server-cloudimg-amd64.img"
                )
                for key, expected in (
                    ("BASE_IMAGE_URL", upstream),
                    ("BASE_IMAGE_DOWNLOAD_URL", mirror),
                    ("BASE_IMAGE_SHA256", digest),
                ):
                    self.assertEqual(
                        re.findall(rf"^  {key}: (\S+)$", text, re.MULTILINE),
                        [expected],
                    )
                self.assertIn(f'test "$BASE_IMAGE_DOWNLOAD_URL" = "{mirror}"', text)
                self.assertIn(f"BASE_IMAGE_SHA256: {digest}", text)
                self.assertIn("uses: ./.github/actions/verified-ubuntu-image", text)
                self.assertIn("sha256: ${{ env.BASE_IMAGE_SHA256 }}", text)
                self.assertIn("sha256sum --check --strict", text)
                self.assertIn("qemu-img info", text)
                self.assertNotIn("curl --fail --location --proto", text)
                build_anchor = (
                    "Install pinned Rust toolchain"
                    if "Install pinned Rust toolchain" in text
                    else "Install pinned disposable-VM dependencies"
                    if "Install pinned disposable-VM dependencies" in text
                    else "Download exact-source qualification binaries"
                )
                self.assertLess(
                    text.index("Acquire reviewed Ubuntu image before expensive builds"),
                    text.index(build_anchor),
                )
        action = (ROOT / ".github/actions/verified-ubuntu-image/action.yml").read_text()
        self.assertIn(
            "actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
            action,
        )
        self.assertIn(
            "actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
            action,
        )
        self.assertIn("steps.image-cache.outputs.cache-hit != 'true'", action)
        self.assertNotIn("restore-keys:", action)

    def test_v09_pr_routing_selects_full_for_shared_authority_changes(self) -> None:
        import tomllib

        contract = tomllib.loads(
            (ROOT / "contracts/v09-qualification-routing.toml").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            contract["pull_request_default_lane"], "exact-source-regression"
        )
        self.assertEqual(contract["workflow_call_lane"], "full-qualification")
        self.assertEqual(contract["workflow_dispatch_lane"], "full-qualification")
        for prefix in (
            "crates/linura-control/",
            "crates/linura-core/",
            "crates/linura-agent-runtime/",
            "crates/linura-dbus/",
            "crates/linura-library/",
            "crates/linura-lifecycle/",
            "crates/linura-provider-sdk/",
            "crates/linura-sdk/",
            "apps/linurad/",
            "apps/linuractl/",
            "crates/linura-policy/",
            "crates/linura-protocol/",
            "crates/linura-observation/",
            "crates/linura-persistence-sqlite/",
            "crates/linura-bootstrap/",
            "crates/linura-update/",
        ):
            with self.subTest(prefix=prefix):
                self.assertIn(prefix, contract["full_prefixes"])
        self.assertEqual(
            contract["guidance_only_basenames"], ["AGENTS.md", "README.md"]
        )

    def test_v09_full_vm_jobs_are_path_routed_but_release_calls_remain_full(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/v09-qualification.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("v0.9 qualification scope", workflow)
        self.assertIn("contracts/v09-qualification-routing.toml", workflow)
        self.assertIn('if [[ "$GITHUB_EVENT_NAME" != "pull_request" ]]', workflow)
        self.assertGreaterEqual(
            workflow.count("if: needs.scope.outputs.full_qualification == 'true'"),
            4,
        )
        self.assertIn("v0.9 exact-source regression proof", workflow)
        self.assertIn("if: needs.scope.outputs.full_qualification != 'true'", workflow)
        self.assertIn("Test exact-source v0.9 regression contracts", workflow)
        self.assertIn("Build exact-source adversarial qualification binaries", workflow)

    def test_v09_pr_routing_uses_merge_base_and_classifies_rename_source(self) -> None:
        workflow = (ROOT / ".github/workflows/v09-qualification.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            'merge_base="$(git merge-base "$BASE_SHA" "$SOURCE_SHA")"',
            workflow,
        )
        self.assertIn(
            'git diff --no-renames --name-only -z "$merge_base" "$SOURCE_SHA"',
            workflow,
        )
        self.assertIn('changed_path.read_bytes().split(b"\\0")', workflow)
        self.assertNotIn(
            'git diff --name-only "$BASE_SHA" "$SOURCE_SHA"',
            workflow,
        )

    def test_v010_readiness_seal_excludes_executable_qualification_harnesses(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/v010-qualification.yml").read_text(
            encoding="utf-8"
        )
        match = re.search(
            r'for path in "\$\{changed\[@\]\}"; do\s+case "\$path" in(?P<classifier>.*?)\n\s+\*\)',
            workflow,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(match)
        classifier = match.group("classifier") if match is not None else ""
        self.assertNotIn("|qualification/v010/*|", classifier)
        for retained_path in (
            "qualification/v010/experience-evidence.json",
            "qualification/v010/interactive-workstation-evidence.json",
            "qualification/v010/security-evidence.json",
            "qualification/v010/update-recovery-evidence.json",
            "qualification/v010/experience/*",
            "qualification/v010/interactive-workstation/*",
            "qualification/v010/security/*",
            "qualification/v010/update-recovery/*",
            "qualification/v010/release-matrix/*.json",
            "qualification/v010/release-matrix/*.log",
            "qualification/v010/release-matrix/*.tsv",
            "qualification/v010/release-matrix/*.txt",
        ):
            with self.subTest(path=retained_path):
                self.assertIn(retained_path, classifier)
        self.assertNotIn("qualification/v010/shell-runtime/*", classifier)
        self.assertNotIn("qualification/v010/release-matrix/*.py", classifier)
        self.assertNotIn("qualification/v010/release-matrix/*.sh", classifier)
        self.assertNotIn("qualification/v010/release-matrix/*.rs", classifier)

    def test_v09_regression_lane_cannot_skip_exact_source_contract_tests(self) -> None:
        workflow = (ROOT / ".github/workflows/v09-qualification.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("cargo fmt --all -- --check", workflow)
        self.assertIn("-p linura-firstboot", workflow)
        self.assertIn("-p linura-bootstrap", workflow)
        self.assertIn("-p linura-migrations", workflow)
        self.assertIn("-p linura-update", workflow)
        self.assertIn("-p linura-hardware", workflow)
        self.assertIn("./target/release/linura-firstboot --self-check", workflow)
        self.assertNotIn("steps.cargo-cache.outputs.cache-hit", workflow)

    def test_vm_acceptance_artifacts_are_scenario_and_source_scoped(self) -> None:
        workflow = (ROOT / ".github/workflows/vm-acceptance.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "name: linura-vm-acceptance-${{ inputs.scenario || 'authoritative-observation' }}-${{ inputs.source_sha || github.event.pull_request.head.sha || github.sha }}",
            workflow,
        )
        self.assertIn(
            "SOURCE_SHA: ${{ inputs.source_sha || github.event.pull_request.head.sha || github.sha }}",
            workflow,
        )
        self.assertIn(
            "ref: ${{ inputs.source_sha || github.event.pull_request.head.sha || github.sha }}",
            workflow,
        )
        self.assertNotIn(
            "name: linura-vm-acceptance-${{ github.event.pull_request.head.sha || github.sha }}",
            workflow,
        )
        self.assertIn("name: exact-source disposable VM acceptance", workflow)
        self.assertIn("name: Run repository acceptance scenario", workflow)

    def test_control1_plan_preview_uses_reusable_exact_source_vm(self) -> None:
        workflow = (ROOT / ".github/workflows/control1-plan-preview-vm.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("uses: ./.github/workflows/vm-acceptance.yml", workflow)
        self.assertIn("scenario: control1-plan-preview", workflow)
        self.assertIn('"tests/acceptance/008-control1-plan-preview.json"', workflow)

    def test_hosted_vm_acceptance_is_tcg_and_fail_fast(self) -> None:
        workflow = (ROOT / ".github/workflows/vm-acceptance.yml").read_text(
            encoding="utf-8"
        )
        self.assertRegex(workflow, r"(?m)^\s*VM_ACCELERATION:\s*tcg\s*$")
        self.assertIn('--accel "$VM_ACCELERATION"', workflow)
        self.assertIn('kill -0 "$VM_PID"', workflow)
        self.assertIn(
            '"requested_acceleration": os.environ["VM_ACCELERATION"]', workflow
        )
        self.assertIn("VM-ACCEPTANCE-EVIDENCE.sha256", workflow)

    def test_v06_qualification_uses_verified_kvm_and_retains_all_faults(self) -> None:
        workflow = (ROOT / ".github/workflows/v06-managed-lifecycle-vm.yml").read_text(
            encoding="utf-8"
        )
        guest = (ROOT / "tests/acceptance/v06/qualify-guest.sh").read_text(
            encoding="utf-8"
        )
        cases = (
            ROOT / "apps/linura-authorityd/tests/s21/ordinary_release.rs"
        ).read_text(encoding="utf-8")
        self.assertIn("  VM_ACCELERATION: kvm\n", workflow)
        self.assertNotIn("  VM_ACCELERATION: tcg\n", workflow)
        self.assertNotIn("  VM_ACCELERATION: auto\n", workflow)
        self.assertIn("name: Verify usable KVM before expensive builds", workflow)
        self.assertIn('test "$VM_ACCELERATION" = kvm', workflow)
        self.assertIn("os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW", workflow)
        self.assertIn("fcntl.ioctl(fd, 0xAE00, 0)", workflow)
        self.assertIn("if version != 12:", workflow)
        self.assertIn("sudo chmod 0600 /dev/kvm", workflow)
        self.assertIn('--accel "$VM_ACCELERATION"', workflow)
        self.assertLess(
            workflow.index("name: Verify usable KVM before expensive builds"),
            workflow.index("name: Run deterministic v0.6 fault matrix on exact source"),
        )
        self.assertLess(
            workflow.index("name: Verify usable KVM before expensive builds"),
            workflow.index(
                "name: Acquire reviewed Ubuntu image before expensive builds"
            ),
        )
        self.assertIn(
            '"virtualization": {"acceleration": os.environ["VM_ACCELERATION"]}',
            workflow,
        )
        for command in (
            "--test-threads=1 --nocapture 2>&1 | tee /tmp/v06-matrix.log",
            "--test-threads=2 2>&1 | tee /tmp/v06-concurrent-matrix.log",
            "--test-threads=1 --nocapture --skip s17_managed_ --skip s21_managed_",
        ):
            self.assertIn(command, guest)
        self.assertIn("test result: ok. 78 passed; 0 failed;", guest)
        self.assertIn("test result: ok. 11 passed; 0 failed;", guest)
        self.assertNotIn("s21-ordinary-handoff-case-start", cases)
        self.assertNotIn("s21-ordinary-handoff-case-passed", cases)
        self.assertNotIn("s21-ordinary-handoff-stage=", cases)
        self.assertIn("require_live_contract() {", guest)
        self.assertIn('GetNameOwner s "$service"', guest)
        self.assertIn('if [[ "$observed" != "$owner" ]]; then', guest)
        self.assertIn("busctl --system --timeout=3s introspect", guest)
        self.assertIn("D-Bus contract never became responsive", guest)
        self.assertIn(
            'require_live_contract "$authority_dest" "$authority_path"', guest
        )
        self.assertIn("ConvergeSystemdActiveState linura-authorityd.service", guest)
        self.assertIn("SetManagedActiveState linura-executor-systemd.service", guest)

    def test_trusted_release_proof_requires_all_mandatory_qualification(self) -> None:
        workflow = (ROOT / ".github/workflows/trusted-release-proof.yml").read_text(
            encoding="utf-8"
        )
        self.assertEqual(
            workflow.count("uses: ./.github/workflows/vm-acceptance.yml"), 2
        )
        self.assertIn("observation-acceptance:", workflow)
        self.assertIn("plan-preview-acceptance:", workflow)
        self.assertIn("scenario: authoritative-observation", workflow)
        self.assertIn("scenario: control1-plan-preview", workflow)
        self.assertIn("durability-qualification:", workflow)
        self.assertIn("uses: ./.github/workflows/v04-durability-vm.yml", workflow)
        self.assertIn("enospc-qualification:", workflow)
        self.assertIn("uses: ./.github/workflows/v04-enospc-recovery-vm.yml", workflow)
        self.assertIn("executor-verifier-qualification:", workflow)
        self.assertIn(
            "uses: ./.github/workflows/v05-executor-verifier-vm.yml", workflow
        )
        self.assertIn("managed-lifecycle-qualification:", workflow)
        self.assertIn(
            "uses: ./.github/workflows/v06-managed-lifecycle-vm.yml", workflow
        )
        self.assertIn("library-qualification:", workflow)
        self.assertIn(
            "uses: ./.github/workflows/v07-library-qualification.yml", workflow
        )
        self.assertIn("agent-qualification:", workflow)
        self.assertIn("uses: ./.github/workflows/v08-agent-qualification.yml", workflow)
        self.assertIn("firstboot-qualification:", workflow)
        self.assertIn("uses: ./.github/workflows/v09-qualification.yml", workflow)
        self.assertIn("source_sha: ${{ github.sha }}", workflow)
        self.assertIn(
            "needs: [validate, observation-acceptance, plan-preview-acceptance, durability-qualification, enospc-qualification, executor-verifier-qualification, managed-lifecycle-qualification, library-qualification, agent-qualification, firstboot-qualification]",
            workflow,
        )
        self.assertIn("aggregate-proof:", workflow)
        self.assertIn("v010-qualification-shell-runtime:", workflow)
        self.assertIn("v010-prepared-shell-runtime:", workflow)
        self.assertIn(
            "needs: [validate, agent-qualification, firstboot-qualification, v010-qualification-shell-runtime, v010-prepared-shell-runtime, build]",
            workflow,
        )
        self.assertIn(
            "source_sha: ${{ needs.validate.outputs.qualification_source_sha }}",
            workflow,
        )
        self.assertIn("source_sha: ${{ github.sha }}", workflow)
        self.assertIn(
            'test "$(jq -r .source_sha "$qualification_runtime")" = "$QUALIFICATION_SOURCE_SHA"',
            workflow,
        )
        self.assertIn(
            'test "$(jq -r .source_sha "$prepared_runtime")" = "$SOURCE_SHA"', workflow
        )
        self.assertIn(
            'test "$(sha256sum "$PROOF_ROOT/release-payload/linurad" | awk \'{print $1}\')" = "$prepared_linurad_sha256"',
            workflow,
        )
        self.assertIn('"$destination/runtime/pre-seal"', workflow)
        self.assertIn('"$destination/runtime/prepared-release"', workflow)
        self.assertIn(
            'cp -a "$V010_QUALIFICATION_RUNTIME_ROOT"/. "$destination/runtime/pre-seal"/',
            workflow,
        )
        self.assertIn(
            'cp -a "$V010_PREPARED_RUNTIME_ROOT"/. "$destination/runtime/prepared-release"/',
            workflow,
        )
        self.assertIn(
            '"qualification_source_evidence": "runtime/pre-seal/V010-SHELL-RUNTIME-EVIDENCE.json"',
            workflow,
        )
        self.assertIn(
            '"prepared_release_evidence": "runtime/prepared-release/V010-SHELL-RUNTIME-EVIDENCE.json"',
            workflow,
        )
        self.assertIn("linura-v08-agent-${{ github.sha }}", workflow)
        self.assertIn("linura-v09-qualification-${{ github.sha }}", workflow)
        self.assertIn("receipt['schema_version'] = 2", workflow)
        self.assertIn("'qualification/v0.8/qualification.json'", workflow)
        self.assertIn("'qualification/v0.9/qualification.json'", workflow)
        self.assertIn("qualifications['v0.9']", workflow)
        self.assertIn(
            "needs: [validate, observation-acceptance, plan-preview-acceptance, durability-qualification, enospc-qualification, executor-verifier-qualification, managed-lifecycle-qualification, library-qualification, agent-qualification, firstboot-qualification, build, aggregate-proof]",
            workflow,
        )
        self.assertIn("needs.observation-acceptance.result == 'success'", workflow)
        self.assertIn("needs.plan-preview-acceptance.result == 'success'", workflow)
        self.assertIn("needs.durability-qualification.result == 'success'", workflow)
        self.assertIn("needs.enospc-qualification.result == 'success'", workflow)
        self.assertIn(
            "needs.executor-verifier-qualification.result == 'success'", workflow
        )
        self.assertIn(
            "needs.managed-lifecycle-qualification.result == 'success'", workflow
        )
        self.assertIn("needs.library-qualification.result == 'success'", workflow)
        self.assertIn("needs.agent-qualification.result == 'success'", workflow)
        self.assertIn("needs.firstboot-qualification.result == 'success'", workflow)
        self.assertIn("needs.aggregate-proof.result == 'success'", workflow)

    def test_python_package_publication_is_proof_first_and_independently_verified(
        self,
    ) -> None:
        build = (ROOT / ".github/workflows/reusable-release-build.yml").read_text(
            encoding="utf-8"
        )
        release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        verification = (ROOT / ".github/workflows/release-verification.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn("Build exact-source Python wheel", build)
        self.assertIn("Rebuild Python wheel independently", build)
        self.assertEqual(build.count('PYTHON_WHEEL_SOURCE_DATE_EPOCH: "315532800"'), 2)
        self.assertEqual(
            build.count(
                "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
            ),
            2,
        )
        self.assertEqual(build.count('python-version: "3.12.10"'), 2)
        self.assertEqual(build.count("Install hash-locked Python build toolchain"), 2)
        self.assertEqual(build.count("Install hash-locked Ruff"), 1)
        self.assertEqual(build.count("--require-hashes"), 3)
        self.assertEqual(build.count("--only-binary=:all:"), 3)
        self.assertEqual(build.count("--no-build-isolation"), 2)
        self.assertIn('"python_wheel_source_date_epoch"', build)
        self.assertIn('"python_build_requirements_lock_sha256"', build)
        self.assertEqual(
            build.count(
                'SOURCE_DATE_EPOCH="$PYTHON_WHEEL_SOURCE_DATE_EPOCH" python3 -m pip wheel'
            ),
            2,
        )
        self.assertIn("--python-package bindings/python/pyproject.toml", build)
        self.assertIn("Preflight PyPI package version", release)
        self.assertIn("pypi-preflight:", release)
        self.assertIn("needs: [validate, publish]", release)
        self.assertIn("Determine PyPI publication requirement", release)
        pypi_preflight = release.split("\n  pypi-preflight:", 1)[1].split(
            "\n  publish-pypi:", 1
        )[0]
        self.assertIn("Persist exact proven Python artifact", pypi_preflight)
        self.assertIn("overwrite: true", pypi_preflight)
        self.assertIn("publish-pypi:", release)
        self.assertIn("environment:\n      name: pypi", release)
        self.assertEqual(release.count("id-token: write"), 1)
        self.assertIn(
            "needs.pypi-preflight.outputs.publish_required == 'true'", release
        )
        self.assertIn("pypa/gh-action-pypi-publish@", release)
        publish_pypi = release.split("\n  publish-pypi:", 1)[1].split(
            "\n  verify-pypi:", 1
        )[0]
        self.assertIn("path: pypi-publish-dist/", publish_pypi)
        self.assertIn("packages-dir: pypi-publish-dist/", publish_pypi)
        self.assertNotIn("packages-dir: /tmp/", publish_pypi)
        self.assertNotIn("skip-existing: true", release)
        self.assertIn("verify-pypi:", release)
        self.assertIn("Verify exact PyPI publication", release)
        self.assertIn("needs: [validate, publish, verify-pypi]", release)
        self.assertIn(
            "Verify PyPI publication matches complete sealed artifact set", verification
        )
        self.assertIn("python3 tools/pypi_verify.py", verification)
        self.assertFalse((ROOT / ".github/workflows/publish-pypi.yml").exists())
        self.assertNotIn("bootstrap-pypi", release)
        self.assertNotIn("operation:", release)

    def test_release_promotion_verifies_qualification_bound_proof_recursively(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn('receipt.get("schema_version") != 2', workflow)
        self.assertIn(
            "def verify_qualification(version, expected_path, expected_environment=None):",
            workflow,
        )
        self.assertIn(
            'verify_qualification("v0.8", "qualification/v0.8/qualification.json")',
            workflow,
        )
        self.assertIn('"v0.9",', workflow)
        self.assertIn('"qualification/v0.9/qualification.json",', workflow)
        self.assertIn(
            'expected_environment="qualification/ubuntu-24.04-lts/amd64/qemu-tcg-headless"',
            workflow,
        )
        self.assertIn("actual_files != expected_files", workflow)
        self.assertEqual(
            workflow.count("python3 tools/verify_v010_release_proof.py"), 2
        )
        self.assertEqual(
            workflow.count(
                'release_contract.py validate-intent --source-sha "$SOURCE_SHA" --json'
            ),
            2,
        )
        validate_job = workflow.split("\n  validate:", 1)[1].split("\n  publish:", 1)[0]
        publish_job = workflow.split("\n  publish:", 1)[1].split(
            "\n  pypi-preflight:", 1
        )[0]
        self.assertEqual(
            validate_job.count("python3 tools/verify_v010_release_proof.py"), 1
        )
        self.assertEqual(
            publish_job.count("python3 tools/verify_v010_release_proof.py"), 1
        )
        self.assertEqual(
            workflow.count(
                'find "$PROOF_DIR/qualification" -mindepth 2 -type f -print0'
            ),
            2,
        )
        self.assertNotIn(
            'find "$PROOF_DIR/qualification" -mindepth 2 -maxdepth 2 -type f -print0',
            workflow,
        )

        verifier = (ROOT / "tools/verify_v010_release_proof.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('qualification_root.rglob("*")', verifier)
        self.assertIn('declaration.get("runtime_binding")', verifier)
        self.assertIn("PRE_SEAL_RUNTIME_PATH", verifier)
        self.assertIn("PREPARED_RUNTIME_PATH", verifier)
        self.assertIn("sha256(payload_linurad) != prepared_linurad", verifier)
        self.assertIn(
            'declaration.get("qualification_source_sha") != qualification_source_sha',
            verifier,
        )
        self.assertIn(
            'declaration.get("qualification_tree_sha") != qualification_tree_sha',
            verifier,
        )

    def test_v07_library_qualification_is_exact_source_and_machine_readable(
        self,
    ) -> None:
        workflow = (ROOT / ".github/workflows/v07-library-qualification.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "SOURCE_SHA: ${{ inputs.source_sha || github.event.pull_request.head.sha || github.sha }}",
            workflow,
        )
        self.assertIn('test "$(git rev-parse HEAD)" = "$SOURCE_SHA"', workflow)
        self.assertIn("cargo test --locked -p linura-library --lib", workflow)
        self.assertIn(
            "cargo test --locked -p linura-library --test v07_qualification", workflow
        )
        self.assertIn("qualification.json", workflow)
        self.assertIn("portable-roundtrip.sha256", workflow)
        self.assertIn("imported_approval_or_executor_authority", workflow)

    def test_image_plan_is_available_without_mkarchiso(self) -> None:
        result = self.run_tool("python3", "tools/image.py", "plan")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mkarchiso", result.stdout)

    def test_release_manifest_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asset = root / "linurad"
            asset.write_bytes(b"linura")
            digest = hashlib.sha256(asset.read_bytes()).hexdigest()
            (root / "SHA256SUMS").write_text(f"{digest}  linurad\n", encoding="utf-8")
            result = self.run_tool("python3", "tools/release_verify.py", str(root))
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_release_manifest_rejects_unchecksummed_payload_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            asset = root / "linurad"
            asset.write_bytes(b"linura")
            (root / "untracked").write_bytes(b"unexpected")
            digest = hashlib.sha256(asset.read_bytes()).hexdigest()
            (root / "SHA256SUMS").write_text(f"{digest}  linurad\n", encoding="utf-8")
            result = self.run_tool("python3", "tools/release_verify.py", str(root))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "payload assets missing from checksum manifest", result.stderr
            )

    def test_release_payload_rejects_checksummed_undeclared_component_artifact(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            contract = root / "components.toml"
            contract.write_text(
                "schema_version = 1\n\n"
                "[[component]]\n"
                'id = "linurad"\n'
                "release_artifact = true\n"
                'binary = "linurad"\n',
                encoding="utf-8",
            )
            expected_files = {
                "linurad": b"binary",
                "BUILD-ENVIRONMENT.json": b"{}\n",
                "RELEASE-EVIDENCE.json": b"{}\n",
                "RELEASE_NOTES.md": b"notes\n",
                "RELEASE_TAG": b"v0.0.0\n",
                "SOURCE_SHA": b"0" * 40 + b"\n",
                "linura.spdx.json": b"{}\n",
                "surprise-binary": b"unexpected",
            }
            for name, content in expected_files.items():
                (root / name).write_bytes(content)
            manifest_lines = [
                f"{hashlib.sha256((root / name).read_bytes()).hexdigest()}  {name}"
                for name in sorted(expected_files)
            ]
            (root / "SHA256SUMS").write_text(
                "\n".join(manifest_lines) + "\n", encoding="utf-8"
            )

            result = self.run_tool(
                "python3",
                "tools/release_verify.py",
                str(root),
                "--component-contract",
                str(contract),
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                "payload contains undeclared component/artifact files", result.stderr
            )
            self.assertIn("surprise-binary", result.stderr)


if __name__ == "__main__":
    unittest.main()
