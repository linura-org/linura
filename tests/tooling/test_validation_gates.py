from __future__ import annotations

import json
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools import check_validation_gates as gates  # noqa: E402


class ValidationGateTests(unittest.TestCase):
    def test_image_download_location_is_data_and_does_not_allow_execution_overrides(
        self,
    ):
        workflow = (
            "env:\n  BASE_IMAGE_DOWNLOAD_URL: https://fixture.invalid/pinned.img\n"
            "jobs:\n  check:\n    runs-on: ubuntu-24.04\n"
        )
        self.assertTrue(
            gates.workflow_execution_context_guarded(workflow, data_only=True)
        )
        for name in ("BASE_IMAGE_EXECUTABLE", "CURL_CA_BUNDLE", "LD_PRELOAD", "PATH"):
            with self.subTest(name=name):
                self.assertFalse(
                    gates.workflow_execution_context_guarded(
                        workflow.replace("BASE_IMAGE_DOWNLOAD_URL", name),
                        data_only=True,
                    )
                )

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        paths = set(gates.MANDATORY.values())
        paths.update(gates.TOOLCHAIN_DATA_WORKFLOWS)
        paths.update(
            path.relative_to(ROOT).as_posix()
            for path in (ROOT / ".github/workflows").glob("*.y*ml")
        )
        paths.update(
            (
                "tools/xtask/src/main.rs",
                "tools/run_tooling_tests.py",
                "tools/codex/versions.env",
                ".github/actionlint.yaml",
                ".github/workflows/trusted-release-proof.yml",
            )
        )
        for workflow, critical in gates.SPECIALIZED.values():
            paths.add(workflow)
            paths.update(critical)
        for path in paths:
            dest = self.root / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, dest)

    def change(self, path, before, after):
        file = self.root / path
        source = file.read_text()
        self.assertIn(before, source)
        file.write_text(source.replace(before, after, 1))

    def test_v06_concurrent_guest_run_and_retention_cannot_be_removed_or_serialized(
        self,
    ):
        for relative in (
            "tests/acceptance/v06/qualify-guest.sh",
            "tests/acceptance/v06/qualify-host.sh",
        ):
            target = self.root / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / relative).read_bytes())
        self.assertEqual(gates.check(self.root), [])
        guest = self.root / "tests/acceptance/v06/qualify-guest.sh"
        original = guest.read_text()
        command = (
            "/usr/libexec/linura/v06-qualification-matrix --test-threads=2 "
            "| tee /tmp/v06-concurrent-matrix.log"
        )
        self.assertIn(command, original)
        for replacement in (command.replace("=2", "=1"), "true", "echo skipped"):
            with self.subTest(replacement=replacement):
                guest.write_text(original.replace(command, replacement, 1))
                self.assertIn(
                    "tests/acceptance/v06/qualify-guest.sh: unreviewed shell execution",
                    gates.check(self.root),
                )
        guest.write_text(original)
        host = self.root / "tests/acceptance/v06/qualify-host.sh"
        original = host.read_text()
        self.assertIn(" v06-concurrent-matrix.log", original)
        host.write_text(original.replace(" v06-concurrent-matrix.log", "", 1))
        self.assertIn(
            "tests/acceptance/v06/qualify-host.sh: unreviewed shell execution",
            gates.check(self.root),
        )

    def test_tooling_runner_cannot_be_weakened_without_review(self):
        self.assertEqual(gates.check(self.root), [])
        path = self.root / "tools/run_tooling_tests.py"
        source = path.read_text(encoding="utf-8")
        required = "return 0 if valid else 1"
        self.assertIn(required, source)
        path.write_text(source.replace(required, "return 0", 1), encoding="utf-8")
        failures = gates.check(self.root)
        self.assertTrue(
            any(
                "canonical Python tooling runner source changed" in item
                for item in failures
            ),
            failures,
        )

    def test_heavy_ci_storage_cannot_be_skipped_or_replaced_by_an_inert_command(self):
        workflow = self.root / ".github/workflows/vm-acceptance.yml"
        original = workflow.read_text()
        marker = "      - name: Prepare guarded qualification storage"
        for replacement in (
            marker + "\n        if: false",
            marker + "\n        continue-on-error: true",
            marker + "\n        shell: sh",
        ):
            with self.subTest(replacement=replacement):
                workflow.write_text(original.replace(marker, replacement, 1))
                self.assertTrue(
                    any(
                        "storage preparation" in error
                        for error in gates.check(self.root)
                    )
                )
        workflow.write_text(
            original.replace(
                "run: bash scripts/prepare_qualification_storage.sh generic-vm",
                "run: echo 'bash scripts/prepare_qualification_storage.sh generic-vm'",
                1,
            )
        )
        self.assertTrue(
            any("storage preparation" in error for error in gates.check(self.root))
        )

    def test_heavy_ci_root_and_empty_artifact_fallbacks_are_denied(self):
        workflow = self.root / ".github/workflows/vm-acceptance.yml"
        original = workflow.read_text()
        for before, after in (
            (
                "$LINURA_VM_DIR/linura-acceptance.qcow2",
                "$RUNNER_TEMP/linura-acceptance.qcow2",
            ),
            ("path: ${{ env.ARTIFACT_DIR }}", "path: ${{ env.ARTIFACT_DIR }}/"),
        ):
            with self.subTest(after=after):
                self.assertIn(before, original)
                workflow.write_text(original.replace(before, after, 1))
                self.assertTrue(
                    any(
                        "fallback is forbidden" in error
                        for error in gates.check(self.root)
                    )
                )

    def test_evidence_publication_lane_protects_critical_paths_in_pr_and_main(self):
        workflow = gates.SPECIALIZED["evidence-publication"][0]
        paths = (
            ".github/workflows/publish-qualification-evidence.yml",
            "contracts/evidence-publication.toml",
            "tools/evidence_publication.py",
            "tests/tooling/test_evidence_publication.py",
            "tools/check_validation_gates.py",
            "tests/tooling/test_validation_gates.py",
        )
        self.assertEqual(gates.check(self.root), [])
        for path in paths:
            with self.subTest(path=path):
                source = (self.root / workflow).read_text(encoding="utf-8")
                marker = '      - "' + path + '"\n'
                self.assertIn(marker, source)
                (self.root / workflow).write_text(
                    source.replace(marker, "", 2), encoding="utf-8"
                )
                failures = gates.check(self.root)
                self.assertTrue(
                    any(
                        "evidence-publication: missing critical PR trigger: " + path
                        in error
                        for error in failures
                    ),
                    failures,
                )
                self.assertTrue(
                    any(
                        "evidence-publication: main-push routing must cover" in error
                        for error in failures
                    ),
                    failures,
                )
                (self.root / workflow).write_text(source, encoding="utf-8")

    def test_evidence_publication_test_execution_cannot_be_removed_or_nooped(self):
        workflow = gates.SPECIALIZED["evidence-publication"][0]
        target = self.root / workflow
        source = target.read_text(encoding="utf-8")
        original = "run: python3 -m unittest -v tests.tooling.test_evidence_publication"
        self.assertIn(original, source)
        for replacement in ("run: true", "run: echo 'all tests passed'", "run:"):
            with self.subTest(replacement=replacement):
                target.write_text(
                    source.replace(original, replacement, 1), encoding="utf-8"
                )
                failures = gates.check(self.root)
                self.assertTrue(
                    any(
                        "evidence-publication: required test execution missing "
                        "or weakened" in error
                        for error in failures
                    ),
                    failures,
                )
        target.write_text(source, encoding="utf-8")

    def test_evidence_publication_checkout_cannot_be_weakened(self):
        workflow = gates.SPECIALIZED["evidence-publication"][0]
        target = self.root / workflow
        source = target.read_text(encoding="utf-8")
        marker = "          persist-credentials: false\n"
        self.assertIn(marker, source)
        target.write_text(
            source.replace(marker, "          persist-credentials: true\n", 1),
            encoding="utf-8",
        )
        failures = gates.check(self.root)
        self.assertTrue(
            any(
                "evidence-publication: required verified-source checkout missing "
                "or weakened" in error
                for error in failures
            ),
            failures,
        )

    def test_python_formatting_gate_cannot_be_removed_or_weakened(self):
        source = '    run("ruff", &["format", "--check", "."])?;'
        self.assertEqual(gates.check(self.root), [])
        for replacement in ("", '    run("ruff", &["format", "."])?;'):
            with self.subTest(replacement=replacement):
                target = self.root / "tools/xtask/src/main.rs"
                original = target.read_text(encoding="utf-8")
                self.assertIn(source, original)
                target.write_text(
                    original.replace(source, replacement, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any("canonical xtask" in error for error in errors), errors
                )
                target.write_text(original, encoding="utf-8")

    def test_cross_language_source_formatting_cannot_be_skipped(self):
        target = self.root / "tools/xtask/src/main.rs"
        original = target.read_text(encoding="utf-8")
        invocation = '    run("python3", &["tools/check_source_formatting.py"])?;'
        self.assertEqual(original.count(invocation), 1)
        try:
            target.write_text(original.replace(invocation, "", 1), encoding="utf-8")
            errors = gates.check(self.root)
            self.assertTrue(
                any(
                    "canonical xtask execution sequence changed" in error
                    for error in errors
                ),
                errors,
            )
        finally:
            target.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_transitive_local_shell_sourcing_is_rejected(self):
        """Every repository helper is scanned, including nested and unused scripts."""
        for payload in (
            "source tools/codex/versions.env",
            'CONTRACT=tools/codex/versions.env\nsource "$CONTRACT"',
            ". tools/codex/versions.env",
            'eval "source tools/codex/versions.env"',
            'bash -c "source tools/codex/versions.env"',
            *(
                'prefix=tools/codex\ncontract="$prefix/versions.env"\n' + command
                for command in (
                    'command -- source "$contract"',
                    'builtin -- source "$contract"',
                    'command -p -- source "$contract"',
                    'case x in x) command -- source "$contract" ;; esac',
                    'command -- eval "source $contract"',
                    'builtin -- eval "source $contract"',
                    'if false; then :; else source "$contract"; fi',
                    'if false; then :; else . "$contract"; fi',
                    'if false; then :; else command -- source "$contract"; fi',
                    'if false; then :; else builtin -- source "$contract"; fi',
                    'if false; then :; else eval "source $contract"; fi',
                    'if false; then :; else command -- eval "source $contract"; fi',
                    'time -p source "$contract"',
                    'time -p eval "source $contract"',
                    'coproc source "$contract"',
                    'if false; then :; else time -p source "$contract"; fi',
                )
            ),
            *(
                'prefix=tools/codex\ncontract="$prefix/versions.env"\n'
                + f'{shell} -c \'. "$1"\' _ "$contract"'
                for shell in (
                    "dash",
                    "/bin/dash",
                    "zsh",
                    "ksh",
                    "ash",
                    "mksh",
                    "env dash",
                    "command dash",
                    "dash -e",
                )
            ),
        ):
            with self.subTest(payload=payload):
                helper = self.root / "scripts/nested/load-contract.sh"
                helper.parent.mkdir(parents=True, exist_ok=True)
                helper.write_text(
                    "#!/usr/bin/env bash\nset -euo pipefail\n" + payload + "\n",
                    encoding="utf-8",
                )
                try:
                    errors = gates.check(self.root)
                    # Source builtins retain their line-level rejection;
                    # nested interpreters now require whole-file review
                    # regardless of how their input is supplied.
                    self.assertTrue(
                        {
                            "scripts/nested/load-contract.sh: unreviewed local shell source/evaluation",
                            "scripts/nested/load-contract.sh: unreviewed shell execution",
                        }.intersection(errors),
                        errors,
                    )
                finally:
                    helper.unlink()
        self.assertEqual(gates.check(self.root), [])

    def test_ignored_workspace_is_not_source_but_untracked_helper_is(self):
        (self.root / ".gitignore").write_text(".artifacts/\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(["git", "add", "."], cwd=self.root, check=True)

        ignored = self.root / ".artifacts/worktrees/other/scripts/load-contract.sh"
        ignored.parent.mkdir(parents=True)
        ignored.write_text(
            "#!/usr/bin/env bash\nsource tools/codex/versions.env\n",
            encoding="utf-8",
        )
        self.assertEqual(gates.check(self.root), [])

        untracked = self.root / "scripts/untracked-load-contract.sh"
        untracked.write_text(
            "#!/usr/bin/env bash\nsource tools/codex/versions.env\n",
            encoding="utf-8",
        )
        failures = gates.check(self.root)
        self.assertTrue(
            any(
                "scripts/untracked-load-contract.sh: unreviewed local" in failure
                for failure in failures
            ),
            failures,
        )

    def test_repository_source_inventory_failure_is_closed(self):
        (self.root / ".git").write_text("gitdir: missing\n", encoding="utf-8")
        self.assertIn("repository source inventory unavailable", gates.check(self.root))

    def test_dynamic_shell_command_names_are_denied(self):
        for command in (
            '"$loader" "$contract"',
            '$loader "$contract"',
            '"${loader}" "$contract"',
            '"${loader[@]}" "$contract"',
            '"$load"er "$contract"',
            's"$suffix" "$contract"',
            '"$(printf source)" "$contract"',
            '`printf source` "$contract"',
            "$'source' \"$contract\"",
            'command -- "$loader" "$contract"',
            'command -p "$loader" "$contract"',
            'builtin -- "$loader" "$contract"',
            'env -u IGNORED "$loader" "$contract"',
            '/usr/bin/env -u IGNORED "$loader" "$contract"',
            'exec -a ignored "$loader" "$contract"',
            'FLAG=value "$loader" "$contract"',
            '2>/dev/null "$loader" "$contract"',
            'if "$loader" "$contract"; then :; fi',
            'if false; then :; else "$loader" "$contract"; fi',
            'time -p "$loader" "$contract"',
            'coproc "$loader" "$contract"',
            'case x in x) "$loader" "$contract" ;; esac',
            'case x in\nx) "$loader" "$contract" ;;\nesac',
            'output="$("$loader" "$contract")"',
            '[[ "$("$loader" "$contract")" == expected ]]',
            '"$load\\\ner" "$contract"',
        ):
            with self.subTest(command=command):
                self.assertTrue(gates.dynamic_shell_execution(command), command)

    def test_dynamic_shell_helper_cannot_run_before_validated_load(self):
        workflow = self.root / ".github/workflows/security.yml"
        original = workflow.read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract"
        helper = self.root / "tools/dynamic-helper.md"
        workflow.write_text(
            original.replace(
                marker,
                "      - name: Unreviewed helper\n"
                "        run: bash tools/dynamic-helper.md\n" + marker,
                1,
            ),
            encoding="utf-8",
        )
        for command in (
            'loader=source; "$loader" "$contract"',
            'loader=(source); "${loader[@]}" "$contract"',
            'loader=source; command -p "$loader" "$contract"',
            'loader=source; output="$("$loader" "$contract")"',
        ):
            with self.subTest(command=command):
                helper.write_text(
                    'prefix=tools/codex\ncontract="$prefix/versions.env"\n'
                    + command
                    + "\n",
                    encoding="utf-8",
                )
                self.assertIn(
                    "tools/dynamic-helper.md: unreviewed shell execution",
                    gates.check(self.root),
                )

    def test_dynamic_shell_review_binds_every_variable_definition(self):
        relative = "scripts/lint_github_workflows.sh"
        target = self.root / relative
        original = (ROOT / relative).read_text(encoding="utf-8")
        target.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])
        self.assertIn('actionlint_bin="$1"', original)
        target.write_text(
            original.replace('actionlint_bin="$1"', "actionlint_bin=source", 1),
            encoding="utf-8",
        )
        self.assertIn(relative + ": unreviewed shell execution", gates.check(self.root))
        target.write_text("printf '%s\\n' changed\n", encoding="utf-8")
        self.assertIn(relative + ": unreviewed shell execution", gates.check(self.root))

    def test_backlight_offline_installer_binds_every_command_and_image(self):
        relative = "packaging/backlight/install-secure-entry.sh"
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        original = (ROOT / relative).read_text(encoding="utf-8")
        target.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])
        for changed in (
            original.replace("/usr/lib/linura/linura-backlight-worker", "$1", 1),
            original.replace("linura-backlight-entry", "linura-display-entry"),
            original.replace('"+$entry_gid"', '"$entry_gid"', 1),
            original.replace("/usr/bin/sha256sum", "/usr/bin/true"),
            original.replace("2755", "4755"),
            original + "exit 0\n",
        ):
            with self.subTest(changed=changed):
                self.assertNotEqual(changed, original)
                target.write_text(changed, encoding="utf-8")
                self.assertIn(
                    relative + ": unreviewed shell execution", gates.check(self.root)
                )

    def test_display_entry_installer_review_binds_fixed_paths_and_complete_body(self):
        relative = "packaging/hyprland-display/install-secure-entry.sh"
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        original = (ROOT / relative).read_text(encoding="utf-8")
        target.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])
        for changed in (
            original.replace("image=/usr/bin/Hyprland", 'image="$1"', 1),
            original.replace('"+$entry_gid"', '"$entry_gid"', 1),
            original + "exit 0\n",
        ):
            with self.subTest(changed=changed):
                target.write_text(changed, encoding="utf-8")
                self.assertIn(
                    relative + ": unreviewed shell execution", gates.check(self.root)
                )

    def test_native_session_review_binds_denial_commands_and_complete_body(self):
        relative = "tests/acceptance/v06/qualify-native-session.sh"
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        original = (ROOT / relative).read_text(encoding="utf-8")
        target.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])
        for changed in (
            original.replace(
                "RestoreOriginalDisplayLayout ststtssss",
                "ApplyDisplayLayout ststtssss",
                1,
            ),
            original.replace(
                "native-session-original-restoration-root-denied",
                "weakened-root-check",
                1,
            ),
            original + "exit 0\n",
        ):
            with self.subTest(changed=changed != original):
                self.assertNotEqual(changed, original)
                target.write_text(changed, encoding="utf-8")
                self.assertIn(
                    relative + ": unreviewed shell execution", gates.check(self.root)
                )

    def test_dynamic_shell_interpreters_require_review_for_every_input(self):
        commands = (
            'bash < "$contract"',
            'bash 0< "$contract"',
            "bash <&3",
            'bash /dev/stdin < "$contract"',
            'bash /dev/fd/3 3< "$contract"',
            'bash /proc/self/fd/3 3< "$contract"',
            'cat "$contract" | bash',
            'bash <<< "$payload"',
            "bash <<'INPUT'\necho payload\nINPUT",
            'bash -s -- < "$contract"',
            'bash --noprofile --norc -s < "$contract"',
            'command -- /bin/bash < "$contract"',
            'env -u IGNORED /usr/bin/sh < "$contract"',
            '/usr/bin/env -u IGNORED /bin/sh < "$contract"',
            '"/usr/bin/env" "bash" < "$contract"',
            'exec -a label bash < "$contract"',
            'env -S "bash -s" < "$contract"',
            'env --split-string="sh -s" < "$contract"',
            'busybox sh < "$contract"',
            'toybox sh < "$contract"',
            '3<"$contract" bash <&3',
            'if false; then :; else bash < "$contract"; fi',
            'output="$(bash < "$contract")"',
            'ba"sh" < "$contract"',
            'ba\\\nsh < "$contract"',
            "bash scripts/ordinary.sh",
        )
        for command in commands:
            with self.subTest(command=command):
                self.assertTrue(
                    gates.dynamic_shell_execution(command, literal_interpreters=True),
                    command,
                )
        for shell in ("bash", "dash", "zsh", "ksh", "ash", "mksh", "sh"):
            with self.subTest(shell=shell):
                self.assertTrue(
                    gates.dynamic_shell_execution(
                        shell + ' < "$contract"', literal_interpreters=True
                    )
                )
        for data in (
            '# bash < "$contract"',
            'printf "%s\\n" bash',
            "command -v bash",
            '[[ "$value" == bash ]]',
            "arguments=(bash)",
        ):
            with self.subTest(data=data):
                self.assertFalse(
                    gates.dynamic_shell_execution(data, literal_interpreters=True), data
                )

    def test_dynamic_shell_bootstrap_closure_is_interpreter_independent(self):
        self.assertEqual(gates.local_shell_sources_guarded(self.root), [])
        commands = (
            'bash < "$contract"',
            'cat "$contract" | bash',
            'bash <<< "$payload"',
            "python3 -c 'exec(open(\"payload\").read())'",
            "node tools/load-contract.js",
            "ruby tools/load-contract.rb",
            "perl tools/load-contract.pl",
            "./tools/native-loader",
            "contract=elsewhere",
            "# Even changing a comment requires an explicit complete-file review.",
        )
        for relative in gates.PREVALIDATION_SHELL_FILES:
            target = self.root / relative
            original = target.read_text(encoding="utf-8")
            for command in commands:
                with self.subTest(helper=relative, command=command):
                    target.write_text(
                        original
                        + '\nprefix=tools/codex\ncontract="$prefix/versions.env"\n'
                        + command
                        + "\n",
                        encoding="utf-8",
                    )
                    self.assertIn(
                        relative + ": unreviewed shell execution",
                        gates.local_shell_sources_guarded(self.root),
                    )
            target.write_text(original, encoding="utf-8")

    def test_dynamic_shell_bootstrap_closure_cannot_disappear_or_be_symlinked(self):
        for relative in gates.PREVALIDATION_SHELL_FILES:
            target = self.root / relative
            original = target.read_bytes()
            for kind in ("missing", "symlink"):
                with self.subTest(helper=relative, kind=kind):
                    target.unlink()
                    if kind == "symlink":
                        target.symlink_to(ROOT / relative)
                    self.assertIn(
                        relative + ": missing or symlinked pre-validation bootstrap",
                        gates.local_shell_sources_guarded(self.root),
                    )
                    if target.is_symlink():
                        target.unlink()
                    target.write_bytes(original)

    def test_dynamic_shell_full_file_review_uses_raw_bytes(self):
        relative = "scripts/lib/codex_source_state.sh"
        target = self.root / relative
        original = target.read_bytes()
        self.assertNotIn(b"\r", original)
        target.write_bytes(original.replace(b"\n", b"\r\n"))
        self.assertIn(
            relative + ": unreviewed shell execution",
            gates.local_shell_sources_guarded(self.root),
        )

    def test_dynamic_shell_redirected_input_in_new_helpers_is_denied(self):
        helper = self.root / "tools/stdin-loader.sh"
        for command in (
            'bash < "$contract"',
            'cat "$contract" | bash',
            'bash <<< "$payload"',
            'command -- sh < "$contract"',
            'env -S "sh -s" < "$contract"',
        ):
            with self.subTest(command=command):
                helper.write_text(
                    'prefix=tools/codex\ncontract="$prefix/versions.env"\n'
                    + command
                    + "\n",
                    encoding="utf-8",
                )
                self.assertIn(
                    "tools/stdin-loader.sh: unreviewed shell execution",
                    gates.local_shell_sources_guarded(self.root),
                )

    def test_dynamic_shell_workflow_command_names_are_denied(self):
        original = (self.root / ".github/workflows/security.yml").read_text(
            encoding="utf-8"
        )
        marker = "          set -euo pipefail\n"
        for command in (
            '"${loader[@]}" "$contract"',
            's"$suffix" "$contract"',
            'builtin -- "$loader" "$contract"',
            'command -p "$loader" "$contract"',
            'FLAG=value "$loader" "$contract"',
            'if false; then :; else "$loader" "$contract"; fi',
            '"$(printf source)" "$contract"',
        ):
            with self.subTest(command=command):
                changed = original.replace(
                    marker,
                    marker + "          " + command + "\n",
                    1,
                )
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(changed, require_load=True),
                    command,
                )

    def test_dynamic_shell_arguments_and_diagnostics_are_not_commands(self):
        for command in (
            'printf "%s\\n" "$loader" "$contract"',
            'command -v "$command_name"',
            'command -V "$command_name"',
            '[[ "$value" == foo || "$value" == bar ]]',
            'arguments=("$loader" "$contract")',
            '# "$loader" "$contract"',
        ):
            with self.subTest(command=command):
                self.assertFalse(gates.dynamic_shell_execution(command), command)

    def test_dynamic_shell_quoted_literal_builtins_are_reviewed(self):
        helper = self.root / "tools/quoted-source.sh"
        for command in (
            '"source" "$contract"',
            'so"ur"ce "$contract"',
            '\\source "$contract"',
            'builtin -- "source" "$contract"',
            'command -p "eval" "$payload"',
        ):
            with self.subTest(command=command):
                helper.write_text(command + "\n", encoding="utf-8")
                self.assertIn(
                    "tools/quoted-source.sh: unreviewed local shell source/evaluation",
                    gates.check(self.root),
                )

    def test_toolchain_preload_rejects_every_unreviewed_execution_type(self):
        for name in gates.TOOLCHAIN_DATA_WORKFLOWS:
            original = (self.root / name).read_text(encoding="utf-8")
            lines = original.splitlines()
            loader = next(
                index
                for index, line in enumerate(lines)
                if gates.TOOLCHAIN_WORKFLOW_LOAD in line
            )
            step = loader
            while not lines[step].startswith("      - "):
                step -= 1
            marker = lines[step] + "\n"
            for injected in (
                "      - name: Python helper\n        run: python3 tools/load_contract.py\n",
                "      - name: Python inline\n        run: python3 -c 'exec(open(\"payload\").read())'\n",
                "      - name: Node helper\n        run: node tools/load_contract.js\n",
                "      - name: Other interpreter\n        run: ruby tools/load_contract.rb\n",
                "      - name: Native helper\n        run: ./tools/load-contract\n",
                "      - uses: ./.github/actions/load-contract\n",
                "      - uses: attacker/load-contract@0123456789012345678901234567890123456789\n",
                "      - run: echo apparently-harmless\n",
            ):
                with self.subTest(workflow=name, injected=injected):
                    self.assertFalse(
                        gates.toolchain_data_loads_guarded(
                            original.replace(marker, injected + marker, 1),
                            require_load=True,
                            workflow_name=name,
                        )
                    )

    def test_toolchain_preload_inherited_function_executes_before_validator(self):
        source = (self.root / ".github/workflows/security.yml").read_text()
        contract = self.root / "tools/codex/versions.env"
        contract.write_text(
            contract.read_text() + '\nprintf executed > "$PROBE_MARKER"\n'
        )
        marker = self.root / "function-executed"
        function = (
            '() { /bin/bash "$PROBE_CONTRACT"; '
            "printf '%s\\n' 'x x x x x x x x x x x x'; }"
        )
        step = source.split("      - name: Load repository toolchain contract\n", 1)[
            1
        ].split("      - name:", 1)[0]
        command = textwrap.dedent(step.split("        run: |\n", 1)[1])
        result = subprocess.run(
            ["/bin/bash", "--noprofile", "--norc", "-euo", "pipefail", "-c", command],
            cwd=self.root,
            env={
                "PATH": os.defpath,
                "BASH_FUNC_python3%%": function,
                "PROBE_CONTRACT": str(contract),
                "PROBE_MARKER": str(marker),
                "GITHUB_ENV": str(self.root / "github-env"),
            },
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(marker.read_text(), "executed")
        changed = source.replace(
            "permissions:\n",
            "env:\n  BASH_FUNC_python3%%: " + json.dumps(function) + "\npermissions:\n",
            1,
        )
        self.assertFalse(gates.toolchain_data_loads_guarded(changed, require_load=True))

    def test_toolchain_preload_environment_inheritance_is_data_only(self):
        source = (self.root / ".github/workflows/security.yml").read_text()
        for key in (
            "BASH_FUNC_python3%%",
            "BASH_FUNC_set%%",
            "BASH_FUNC_read%%",
            "BASH_FUNC_printf%%",
            "BASH_FUNC_bash%%",
            "BASH_FUNC_git%%",
            "BASH_FUNC_python3()",
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "PYTHONPATH",
            "PATH",
            "NODE_OPTIONS",
            "CDPATH",
            "GLOBIGNORE",
            "FUTURE_INTERPRETER_HOOK",
        ):
            for scope, before, after in (
                (
                    "workflow",
                    "permissions:\n",
                    f"env:\n  {key}: injected\npermissions:\n",
                ),
                (
                    "job",
                    "    runs-on: ubuntu-24.04\n",
                    f"    env:\n      {key}: injected\n    runs-on: ubuntu-24.04\n",
                ),
                (
                    "step",
                    "      - name: Install pinned Rust toolchain\n",
                    "      - name: Install pinned Rust toolchain\n"
                    f"        env:\n          {key}: injected\n",
                ),
            ):
                with self.subTest(key=key, scope=scope):
                    changed = source.replace(before, after, 1)
                    self.assertNotEqual(changed, source)
                    self.assertFalse(
                        gates.toolchain_data_loads_guarded(changed, require_load=True)
                    )

    def test_toolchain_preload_environment_maps_cannot_hide_keys(self):
        source = (self.root / ".github/workflows/security.yml").read_text()
        for header in ("env:", "env :", "'env':", '"\\u0065nv":'):
            for value in (
                ' {"BASH_FUNC_python3%%": "() { :; }"}\n',
                " ${{ fromJSON(inputs.environment) }}\n",
                " &environment\n  SOURCE_SHA: literal\n",
                " *environment\n",
                "\n  'BASH_FUNC_python3%%': injected\n",
                '\n  "BASH_FUNC_python3\\u0025\\u0025": injected\n',
                "\n  <<: {BASH_FUNC_python3%%: injected}\n",
                "\n  SOURCE_SHA: literal\n  SOURCE_SHA: duplicate\n",
                "\n  SOURCE_SHA:\n    nested: value\n",
                "\n  PATH : injected\n",
                "\n  BASH_FUNC_python3%%: |\n    () { :; }\n",
                "\n  ${{ matrix.variable }}: injected\n",
            ):
                with self.subTest(header=header, value=value):
                    changed = source.replace(
                        "permissions:\n", header + value + "permissions:\n", 1
                    )
                    self.assertFalse(
                        gates.toolchain_data_loads_guarded(changed, require_load=True)
                    )

    def test_toolchain_preload_runner_cannot_replace_interpreter(self):
        source = (self.root / ".github/workflows/security.yml").read_text()
        for replacement in (
            "    runs-on: self-hosted\n",
            "    runs-on: ${{ inputs.runner }}\n",
            "    runs-on: ubuntu-24.04\n    container: attacker/image\n",
            "    runs-on: ubuntu-24.04\n    container : {image: attacker/image}\n",
            "    runs-on: ubuntu-24.04\n    services:\n      unreviewed:\n        image: attacker/image\n",
        ):
            with self.subTest(replacement=replacement):
                changed = source.replace("    runs-on: ubuntu-24.04\n", replacement, 1)
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(changed, require_load=True)
                )

    def test_toolchain_preload_environment_syntax_is_not_inferred_from_run_data(self):
        source = (self.root / ".github/workflows/security.yml").read_text()
        source += (
            "      - name: Emit inert example\n"
            "        run: |\n"
            "          cat <<'DATA'\n"
            "          env: {BASH_FUNC_python3%%: inert}\n"
            "          DATA\n"
        )
        self.assertTrue(gates.toolchain_data_loads_guarded(source, require_load=True))
        for workflow in gates.TOOLCHAIN_DATA_WORKFLOWS:
            with self.subTest(workflow=workflow):
                self.assertTrue(
                    gates.toolchain_data_loads_guarded(
                        (ROOT / workflow).read_text(),
                        require_load=True,
                        workflow_name=workflow,
                    )
                )

    def test_actionlint_configuration_cannot_bypass_checks(self):
        target = self.root / ".github/actionlint.yaml"
        original = target.read_text()
        for changed in (
            original.replace("ubuntu-26.04", "*"),
            original + "paths:\n  '**':\n    ignore:\n      - '.*'\n",
            original.replace("ubuntu-26.04", "attacker-runner"),
            "",
        ):
            with self.subTest(changed=changed):
                target.write_text(changed)
                self.assertTrue(
                    any(
                        "actionlint configuration" in error
                        for error in gates.check(self.root)
                    )
                )
        target.write_text(original)
        alternate = self.root / ".github/actionlint.yml"
        alternate.write_text("paths:\n  '**':\n    ignore: ['.*']\n")
        self.assertTrue(
            any("alternate configuration" in error for error in gates.check(self.root))
        )
        alternate.unlink()
        alternate.symlink_to("missing-actionlint-config")
        self.assertTrue(
            any("alternate configuration" in error for error in gates.check(self.root))
        )
        alternate.unlink()
        self.assertEqual(gates.check(self.root), [])

    def test_graphical_runtime_runner_exception_is_narrow_and_pinned(self):
        workflow = ".github/workflows/v010-shell-runtime-qualification.yml"
        source = (ROOT / workflow).read_text()
        runner = "runs-on: ubuntu-26.04"
        parts = source.split(runner)
        self.assertEqual(len(parts), 6)
        self.assertTrue(
            gates.toolchain_data_loads_guarded(
                source, require_load=True, workflow_name=workflow
            )
        )
        for index in range(1, len(parts)):
            for replacement in ("ubuntu-24.04", "ubuntu-latest", "self-hosted"):
                with self.subTest(job=index, replacement=replacement):
                    changed = (
                        runner.join(parts[:index])
                        + f"runs-on: {replacement}"
                        + runner.join(parts[index:])
                    )
                    self.assertFalse(
                        gates.toolchain_data_loads_guarded(
                            changed, require_load=True, workflow_name=workflow
                        )
                    )
        security_name = ".github/workflows/security.yml"
        security = (ROOT / security_name).read_text()
        self.assertFalse(
            gates.toolchain_data_loads_guarded(
                security.replace("ubuntu-24.04", "ubuntu-26.04", 1),
                require_load=True,
                workflow_name=security_name,
            )
        )
        changed = source.replace(
            "    runs-on: ubuntu-26.04\n",
            "    runs-on: ubuntu-26.04\n    container: attacker/image\n",
            1,
        )
        self.assertFalse(
            gates.toolchain_data_loads_guarded(
                changed, require_load=True, workflow_name=workflow
            )
        )

    def test_toolchain_preload_environment_mutations_reach_repository_gate(self):
        path = self.root / ".github/workflows/security.yml"
        original = path.read_text()
        for before, after in (
            ("permissions:\n", "env:\n  BASH_FUNC_python3%%: injected\npermissions:\n"),
            ("permissions:\n", '"env":\n  LD_PRELOAD: injected\npermissions:\n'),
            (
                "    runs-on: ubuntu-24.04\n",
                "    env: ${{ fromJSON(inputs.environment) }}\n"
                "    runs-on: ubuntu-24.04\n",
            ),
            (
                "      - name: Install pinned Rust toolchain\n",
                "      - name: Install pinned Rust toolchain\n"
                "        env:\n          BASH_FUNC_rustup%%: injected\n",
            ),
            (
                "    runs-on: ubuntu-24.04\n",
                "    runs-on: ubuntu-24.04\n    container: attacker/image\n",
            ),
        ):
            with self.subTest(after=after):
                path.write_text(original.replace(before, after, 1))
                self.assertIn(
                    ".github/workflows/security.yml: unsafe toolchain execution or missing validated data load",
                    gates.check(self.root),
                )
        path.write_text(original)
        self.assertEqual(gates.check(self.root), [])

    def test_toolchain_preload_prebootstrap_lanes_share_execution_context_guard(self):
        for workflow, runner, diagnostic in (
            (".github/workflows/codeql.yml", "ubuntu-latest", "analyze"),
            (".github/workflows/codex-environment.yml", "ubuntu-24.04", "codex"),
        ):
            path = self.root / workflow
            original = path.read_text()
            for before, after in (
                (
                    f"    runs-on: {runner}\n",
                    f"    runs-on: {runner}\n    container: attacker/image\n",
                ),
                (
                    "permissions:\n",
                    "env:\n  RUSTC_WRAPPER: injected\npermissions:\n",
                ),
            ):
                with self.subTest(workflow=workflow, after=after):
                    path.write_text(original.replace(before, after, 1))
                    self.assertIn(
                        diagnostic + ": unreviewed workflow execution context",
                        gates.check(self.root),
                    )
            path.write_text(original)
        self.assertEqual(gates.check(self.root), [])

    def test_toolchain_preload_unlisted_workflows_cannot_hide_non_shell_consumers(self):
        workflow = self.root / ".github/workflows/unlisted-consumer.yml"
        helper = self.root / "tools/load_contract.py"
        helper.write_text(
            "from pathlib import Path\n"
            "exec(Path('tools/codex/versions.env').read_text())\n"
        )
        prefix = (
            "name: Unlisted consumer\non:\n  pull_request:\njobs:\n"
            "  consume:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
        )
        for command in (
            "python3 tools/load_contract.py",
            "python3 -m tools.load_contract",
            "node tools/load-contract.mjs",
            "ruby tools/load-contract.rb",
            "./tools/load-contract",
            "python3 -c 'print(1)'",
        ):
            with self.subTest(command=command):
                workflow.write_text(prefix + "      - run: " + command + "\n")
                self.assertIn(
                    ".github/workflows/unlisted-consumer.yml: unguarded workflow job execution",
                    gates.check(self.root),
                )

    def test_toolchain_preload_new_jobs_cannot_inherit_a_workflow_exception(self):
        path = self.root / ".github/workflows/evidence-publication-checks.yml"
        path.write_text(
            path.read_text()
            + "\n  new-consumer:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - run: python3 tools/load_contract.py\n"
        )
        self.assertIn(
            ".github/workflows/evidence-publication-checks.yml: unguarded workflow job execution",
            gates.check(self.root),
        )

    def test_toolchain_preload_checkout_free_exceptions_bind_complete_jobs(self):
        path = self.root / ".github/workflows/release.yml"
        original = path.read_text()
        marker = "      - name: Publish exact proven wheel to PyPI\n"
        self.assertIn(marker, original)
        path.write_text(
            original.replace(
                marker,
                "      - run: python3 tools/load_contract.py\n" + marker,
                1,
            )
        )
        self.assertIn(
            ".github/workflows/release.yml: unguarded workflow job execution",
            gates.check(self.root),
        )

    def test_toolchain_preload_validated_unlisted_job_is_accepted(self):
        path = self.root / ".github/workflows/unlisted-consumer.yml"
        source = (
            "name: Validated consumer\non:\n  pull_request:\njobs:\n"
            "  consume:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
            "      - name: Validate repository toolchain data\n"
            "        id: toolchain_data\n"
            "        run: |\n"
            "          set -euo pipefail\n"
            "          python3 -I -S tools/check_toolchain_env.py tools/codex/versions.env\n"
            "      - run: python3 tools/load_contract.py\n"
        )
        path.write_text(source)
        self.assertEqual(gates.check(self.root), [])

        # Input caching must be scoped to one check, never a previous verdict.
        path.write_text(source.replace("set -euo pipefail", "true", 1))
        self.assertIn(
            ".github/workflows/unlisted-consumer.yml: unguarded workflow job execution",
            gates.check(self.root),
        )
        path.write_text(source)
        self.assertEqual(gates.check(self.root), [])

    def test_toolchain_preload_reviewed_prefixes_cannot_lose_source_authentication(
        self,
    ):
        for relative, job in gates.REVIEWED_PREVALIDATION_PREFIXES:
            with self.subTest(workflow=relative, job=job):
                source = (self.root / relative).read_text()
                header = "  " + job + ":\n"
                start = source.index("    steps:\n", source.index(header))
                validation = source.index(
                    "      - name: Validate repository toolchain data", start
                )
                # Even a normally accepted checkout cannot replace an exact
                # reviewed source-authentication/bootstrap prefix.
                changed = (
                    source[: start + len("    steps:\n")]
                    + "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                    + source[validation:]
                )
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(
                        changed, require_load=True, workflow_name=relative
                    )
                )
                changed = (
                    source[:validation]
                    + "      - run: python3 tools/load_contract.py\n"
                    + source[validation:]
                )
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(
                        changed, require_load=True, workflow_name=relative
                    )
                )

    def test_toolchain_preload_all_checkout_free_exceptions_are_closed(self):
        for relative, job in gates.REVIEWED_CHECKOUT_FREE_JOBS:
            with self.subTest(workflow=relative, job=job):
                source = (self.root / relative).read_text()
                header = "  " + job + ":\n"
                start = source.index("    steps:\n", source.index(header))
                changed = (
                    source[: start + len("    steps:\n")]
                    + "      - run: python3 tools/load_contract.py\n"
                    + source[start + len("    steps:\n") :]
                )
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(
                        changed, require_load=True, workflow_name=relative
                    )
                )

    def test_toolchain_preload_validation_only_step_cannot_be_weakened(self):
        relative = ".github/workflows/evidence-publication-checks.yml"
        source = (self.root / relative).read_text()
        marker = "      - name: Validate repository toolchain data\n"
        for replacement in (
            marker + "        if: false\n",
            marker + "        continue-on-error: true\n",
            marker + "        env:\n          BASH_ENV: /tmp/startup.sh\n",
            marker + "        working-directory: other\n",
            marker + "        shell: bash {0}\n",
        ):
            with self.subTest(replacement=replacement):
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(
                        source.replace(marker, replacement, 1),
                        require_load=True,
                        workflow_name=relative,
                    )
                )

    def test_toolchain_preload_status_overrides_cannot_run_after_rejection(self):
        relative = ".github/workflows/evidence-publication-checks.yml"
        source = (self.root / relative).read_text()
        for condition in (
            "always()",
            "${{ always() }}",
            "${{ failure() }}",
            "${{ !cancelled() }}",
            "${{ !success() }}",
            "${{ success() || true }}",
            "${{ always() && steps.toolchain_data.outcome == 'success' || failure() }}",
            ">-\n          ${{ always() }}",
            "\n          ${{ always() }}",
        ):
            with self.subTest(condition=condition):
                changed = source + (
                    "\n      - name: Unreviewed failure helper\n"
                    "        if: " + condition + "\n"
                    "        run: python3 tools/load_contract.py\n"
                )
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(
                        changed, require_load=True, workflow_name=relative
                    )
                )
                changed = source + (
                    "\n      - if: " + condition + "\n"
                    "        run: python3 tools/load_contract.py\n"
                )
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(
                        changed, require_load=True, workflow_name=relative
                    )
                )
        for condition in gates.TOOLCHAIN_SUCCESS_CONDITIONS:
            with self.subTest(condition=condition):
                changed = source + (
                    "\n      - name: Guarded failure helper\n"
                    "        if: " + condition + "\n"
                    "        run: python3 tools/load_contract.py\n"
                )
                self.assertTrue(
                    gates.toolchain_data_loads_guarded(
                        changed, require_load=True, workflow_name=relative
                    )
                )

    def test_toolchain_preload_trailing_root_metadata_is_not_discarded(self):
        for relative in (
            ".github/workflows/evidence-publication-checks.yml",
            ".github/workflows/release-closure-handoff.yml",
        ):
            source = (self.root / relative).read_text()
            for metadata in (
                "defaults:\n  run:\n    shell: bash --noprofile --norc {0}\n",
                "env:\n  BASH_ENV: ./startup.sh\n",
            ):
                with self.subTest(workflow=relative, metadata=metadata):
                    self.assertFalse(
                        gates.toolchain_data_loads_guarded(
                            source + "\n" + metadata,
                            require_load=True,
                            workflow_name=relative,
                        )
                    )

    def test_toolchain_preload_later_checkouts_cannot_replace_validated_data(self):
        relative = ".github/workflows/evidence-publication-checks.yml"
        source = (self.root / relative).read_text()
        for checkout in (
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
            "      - {uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1}\n",
            '      - {"uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"}\n',
            "      -\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n",
        ):
            with self.subTest(checkout=checkout):
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(
                        source + "\n" + checkout,
                        require_load=True,
                        workflow_name=relative,
                    )
                )
        relative = ".github/workflows/publish-qualification-evidence.yml"
        source = (self.root / relative).read_text()
        self.assertTrue(
            gates.toolchain_data_loads_guarded(
                source,
                require_load=True,
                workflow_name=relative,
            )
        )
        self.assertFalse(
            gates.toolchain_data_loads_guarded(
                source.replace("          path: qualification-source\n", "", 1),
                require_load=True,
                workflow_name=relative,
            )
        )

    def test_toolchain_preload_reusable_workflow_targets_are_validated(self):
        caller = self.root / ".github/workflows/unlisted-caller.yml"
        callee = self.root / ".github/workflows/unlisted-callee.yml"
        caller.write_text(
            "name: Caller\non:\n  pull_request:\njobs:\n"
            "  call:\n    uses: ./.github/workflows/unlisted-callee.yml\n"
        )
        reason = (
            ".github/workflows/unlisted-caller.yml: reusable workflow target "
            "is missing or not callable"
        )
        self.assertIn(reason, gates.check(self.root))
        callee.write_text(
            "name: Callee\non:\n  workflow_call:\njobs:\n"
            "  call:\n    uses: ./.github/workflows/unlisted-caller.yml\n"
        )
        self.assertIn("reusable workflow graph must be acyclic", gates.check(self.root))
        callee.write_text(
            "name: Callee\non:\n  workflow_call:\njobs:\n"
            "  call:\n    uses: ./.github/workflows/ci.yml\n"
        )
        # ci.yml intentionally is not a reusable workflow.
        self.assertTrue(
            any(
                "target is missing or not callable" in item
                for item in gates.check(self.root)
            )
        )
        callee.write_text(
            "name: Callee\non:\n  workflow_call:\njobs:\n"
            "  call:\n    uses: ./.github/workflows/v09-adversarial-security.yml\n"
        )
        self.assertEqual(gates.check(self.root), [])

    def test_toolchain_preload_validation_failure_stops_non_shell_helper(self):
        relative = ".github/workflows/evidence-publication-checks.yml"
        source = (self.root / relative).read_text()
        jobs = gates.section(source, "jobs")
        self.assertIsNotNone(jobs)
        job = gates.section(jobs or "", "verify", 2)
        self.assertIsNotNone(job)
        step = gates.workflow_step(
            job or "", 4, "name", "Validate repository toolchain data"
        )
        self.assertIsNotNone(step)
        code = "\n".join(gates.executable_run_block(step, 4))
        shutil.copyfile(
            ROOT / "tools/check_toolchain_env.py",
            self.root / "tools/check_toolchain_env.py",
        )
        contract = self.root / "tools/codex/versions.env"
        marker = self.root / "helper-ran"
        helper = (
            "\npython3 -c \"from pathlib import Path; Path('helper-ran').touch()\"\n"
        )
        original = contract.read_text()
        for content in (
            original + "UNKNOWN_KEY=1\n",
            original.replace("RUST_VERSION=", "RUST_VERSION=$(false)", 1),
        ):
            with self.subTest(content=content):
                contract.write_text(content)
                result = subprocess.run(
                    ["bash", "--noprofile", "--norc", "-c", code + helper],
                    cwd=self.root,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse(marker.exists())
        contract.write_text(original)
        result = subprocess.run(
            ["bash", "--noprofile", "--norc", "-c", code + helper],
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(marker.is_file())

    def test_toolchain_preload_checks_each_job_including_new_jobs(self):
        original = (self.root / ".github/workflows/security.yml").read_text(
            encoding="utf-8"
        )
        changed = original + (
            "\n  unreviewed-job:\n    runs-on: ubuntu-24.04\n    steps:\n"
            "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
            "      - run: python3 tools/load_contract.py\n"
        )
        self.assertFalse(gates.toolchain_data_loads_guarded(changed, require_load=True))
        for name in gates.TOOLCHAIN_DATA_WORKFLOWS:
            with self.subTest(workflow=name):
                source = (self.root / name).read_text(encoding="utf-8")
                self.assertTrue(
                    gates.toolchain_data_loads_guarded(
                        source, require_load=True, workflow_name=name
                    ),
                    name,
                )

    def test_toolchain_preload_reported_python_helper_is_rejected(self):
        helper = self.root / "tools/load_contract.py"
        helper.write_text(
            'from pathlib import Path\nexec(Path("tools/codex/versions.env").read_text())\n',
            encoding="utf-8",
        )
        workflow = self.root / ".github/workflows/security.yml"
        original = workflow.read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract\n"
        workflow.write_text(
            original.replace(
                marker,
                "      - name: Unreviewed Python helper\n"
                "        run: python3 tools/load_contract.py\n" + marker,
                1,
            ),
            encoding="utf-8",
        )
        self.assertTrue(
            any(
                "security.yml: unsafe toolchain execution" in error
                for error in gates.check(self.root)
            )
        )

    def test_toolchain_preload_each_reusable_build_job_is_independent(self):
        original = (
            self.root / ".github/workflows/reusable-release-build.yml"
        ).read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract\n"
        pieces = original.split(marker)
        self.assertEqual(len(pieces), 3)
        for index in (1, 2):
            modified = list(pieces)
            modified[index - 1] += (
                "      - name: Unreviewed Python before this job's load\n"
                "        run: python3 tools/load_contract.py\n"
            )
            self.assertFalse(
                gates.toolchain_data_loads_guarded(
                    marker.join(modified), require_load=True
                )
            )

    def test_toolchain_preload_checkout_cannot_embed_execution(self):
        original = (self.root / ".github/workflows/security.yml").read_text(
            encoding="utf-8"
        )
        marker = "      - name: Load repository toolchain contract\n"
        for added in (
            "        run: python3 tools/load_contract.py\n",
            "        env:\n          BASH_ENV: tools/startup\n",
            "        if: false\n",
            "        continue-on-error: true\n",
            "        with:\n          path: alternate-checkout\n",
        ):
            with self.subTest(added=added):
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(
                        original.replace(marker, added + marker, 1), require_load=True
                    )
                )

    def test_toolchain_preload_publisher_prefix_is_exact_and_keeps_provenance(self):
        original = (self.root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        checkout = original.index("      - uses: actions/checkout@")
        publisher = original.index(
            "      - name: Validate trusted qualification publisher"
        )
        loader = original.index("      - name: Load repository toolchain contract")
        typing = original.index("      - name: Verify pinned Python basic-mode typing")
        self.assertLess(checkout, publisher)
        self.assertLess(publisher, loader)
        self.assertLess(loader, typing)
        changed = original.replace(
            "          set -euo pipefail\n",
            "          set -euo pipefail\n          python3 tools/load_contract.py\n",
            1,
        )
        self.assertFalse(gates.toolchain_data_loads_guarded(changed, require_load=True))

    def test_toolchain_preload_v08_evidence_initializes_after_validation(self):
        source = (
            self.root / ".github/workflows/v08-agent-qualification.yml"
        ).read_text(encoding="utf-8")
        job = (
            gates.section(gates.section(source, "jobs") or "", "qualification", 2) or ""
        )
        environment_file = self.root / "job-environment"
        source_sha = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        environment = os.environ.copy()
        environment.update(
            GITHUB_ENV=str(environment_file),
            SOURCE_SHA=source_sha,
            GITHUB_REPOSITORY="fixture/linura",
        )
        for label in (
            "Assert exact source and pinned toolchain",
            "Initialize evidence directory",
        ):
            step = gates.workflow_step(job, 4, "name", label)
            script = "\n".join(gates.executable_run_block(step, 4))
            self.assertTrue(script)
            script = script.replace("${{ runner.temp }}", str(self.root))
            completed = subprocess.run(
                ["bash", "-c", script],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            for line in environment_file.read_text(encoding="utf-8").splitlines():
                key, value = line.split("=", 1)
                self.assertIn(key, {"RUST_VERSION", "ARTIFACT_DIR"})
                environment[key] = value
        status = (
            self.root / "linura-v08-agent-artifacts/qualification-status.txt"
        ).read_text(encoding="utf-8")
        self.assertIn("state=started\n", status)
        self.assertIn(f"exact_source_sha={source_sha}\n", status)
        self.assertIn("repository=fixture/linura\n", status)
        self.assertIn(f"rust_version={environment['RUST_VERSION']}\n", status)

    def test_remote_guest_shell_exceptions_are_exact(self):
        relative = "scripts/qualification/v09-adversarial-guest.sh"
        target = self.root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
        original = target.read_text(encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])
        for modified in (
            original + '\ndash -c \'. "$1"\' _ "$contract"\n',
            original.replace(
                'remote "sudo -n bash -lc $quoted"',
                'remote "sudo -n bash -lc $quoted"; :',
                1,
            ),
        ):
            with self.subTest(modified=modified != original):
                self.assertNotEqual(modified, original)
                target.write_text(modified, encoding="utf-8")
                errors = gates.check(self.root)
                self.assertIn(relative + ": unreviewed shell execution", errors)
        target.unlink()
        self.assertEqual(gates.check(self.root), [])

    def test_unlisted_shell_helpers_cannot_source_toolchain(self):
        for relative in (
            "tools/load-contract.sh",
            "load-contract.sh",
            "unlisted/nested/load-contract.sh",
            "tools/launcher",
        ):
            with self.subTest(relative=relative):
                helper = self.root / relative
                helper.parent.mkdir(parents=True, exist_ok=True)
                helper.write_text(
                    "#!/usr/bin/env bash\n"
                    "set -euo pipefail\n"
                    "source tools/codex/versions.env\n",
                    encoding="utf-8",
                )
                failures = gates.check(self.root)
                self.assertTrue(
                    any(
                        relative + ": unreviewed local" in failure
                        for failure in failures
                    ),
                    failures,
                )
                helper.unlink()
        self.assertEqual(gates.check(self.root), [])

    def test_shell_shebang_is_scanned_for_arbitrary_suffixes(self):
        for relative in (
            "tools/load-contract.run",
            "tools/load-contract.txt",
            "nested/load-contract.custom",
            "load-contract.python",
        ):
            with self.subTest(relative=relative):
                helper = self.root / relative
                helper.parent.mkdir(parents=True, exist_ok=True)
                helper.write_text(
                    "#!/usr/bin/env bash\nsource tools/codex/versions.env\n",
                    encoding="utf-8",
                )
                failures = gates.check(self.root)
                self.assertTrue(
                    any(
                        relative + ": unreviewed local" in failure
                        for failure in failures
                    ),
                    failures,
                )
                helper.unlink()
        self.assertEqual(gates.check(self.root), [])

    def test_executable_shebang_free_helpers_are_scanned(self):
        helper = self.root / "tools/load-contract.md"
        helper.parent.mkdir(parents=True, exist_ok=True)
        workflow = self.root / ".github/workflows/security.yml"
        original = workflow.read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract"
        self.assertIn(marker, original)
        try:
            workflow.write_text(
                original.replace(
                    marker,
                    "      - name: Run executable helper\n"
                    "        run: ./tools/load-contract.md\n" + marker,
                    1,
                ),
                encoding="utf-8",
            )
            contract_prefix = 'prefix=tools/codex\ncontract="$prefix/versions.env"\n'
            for command in (
                'source "$contract"',
                'case x in x) . "$contract" ;; esac',
                'eval "source $contract"',
                'cmd="source $contract"\ncase x in x) eval "$cmd" ;; esac',
                'cmd="source $contract"\nif eval "$cmd"; then :; fi',
            ):
                with self.subTest(command=command):
                    helper.write_text(f"{contract_prefix}{command}\n", encoding="utf-8")
                    helper.chmod(0o755)
                    failures = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "tools/load-contract.md: unreviewed local" in failure
                            for failure in failures
                        ),
                        failures,
                    )
        finally:
            workflow.write_text(original, encoding="utf-8")
            helper.unlink(missing_ok=True)
        self.assertEqual(gates.check(self.root), [])

    def test_executable_python_shebang_is_not_interpreted_as_shell(self):
        helper = self.root / "tools/not-a-shell.py"
        helper.parent.mkdir(parents=True, exist_ok=True)
        try:
            helper.write_text(
                '#!/usr/bin/env python3\npayload = """\n'
                'source tools/codex/versions.env\n"""\n',
                encoding="utf-8",
            )
            helper.chmod(0o755)
            self.assertEqual(gates.check(self.root), [])
        finally:
            helper.unlink(missing_ok=True)

    def test_uninvoked_executable_helper_is_still_audited(self):
        helper = self.root / "tools/unlisted.payload"
        helper.parent.mkdir(parents=True, exist_ok=True)
        try:
            helper.write_text(
                'prefix=tools/codex\ncontract="$prefix/versions.env"\n'
                'source "$contract"\n',
                encoding="utf-8",
            )
            helper.chmod(0o755)
            failures = gates.check(self.root)
            self.assertTrue(
                any(
                    "tools/unlisted.payload: unreviewed local" in failure
                    for failure in failures
                ),
                failures,
            )
        finally:
            helper.unlink(missing_ok=True)
        self.assertEqual(gates.check(self.root), [])

    def test_conditional_shell_sources_are_rejected(self):
        for command in (
            'if source "$contract"; then',
            'elif source "$contract"; then',
            'while source "$contract"; do',
            'until . "$contract"; do',
            'if ! source "$contract"; then',
            'if builtin source "$contract"; then',
            'if command source "$contract"; then',
        ):
            with self.subTest(command=command):
                helper = self.root / "tools/load-contract.run"
                helper.parent.mkdir(parents=True, exist_ok=True)
                helper.write_text(
                    "#!/usr/bin/env bash\ncontract=tools/codex/versions.env\n"
                    + command
                    + "\n  :\nfi\n",
                    encoding="utf-8",
                )
                failures = gates.check(self.root)
                self.assertTrue(
                    any(
                        "tools/load-contract.run: unreviewed local" in failure
                        for failure in failures
                    ),
                    failures,
                )
                helper.unlink()
        self.assertEqual(gates.check(self.root), [])

    def test_workflow_cannot_hide_unguarded_helper_invocation(self):
        helper = self.root / "tools/load-contract.sh"
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_text(
            "#!/usr/bin/env bash\nsource tools/codex/versions.env\n",
            encoding="utf-8",
        )
        workflow = self.root / ".github/workflows/security.yml"
        old = workflow.read_text(encoding="utf-8")
        try:
            workflow.write_text(
                old.replace(
                    "      - name: Load repository toolchain contract",
                    "      - name: Execute untrusted helper\n"
                    "        run: bash tools/load-contract.sh\n"
                    "      - name: Load repository toolchain contract",
                    1,
                ),
                encoding="utf-8",
            )
            failures = gates.check(self.root)
            self.assertTrue(
                any(
                    "tools/load-contract.sh: unreviewed local" in failure
                    for failure in failures
                ),
                failures,
            )
        finally:
            workflow.write_text(old, encoding="utf-8")

    def test_interpreter_invoked_shebang_free_files_are_scanned(self):
        helper = self.root / "tools/load-contract.md"
        helper.parent.mkdir(parents=True, exist_ok=True)
        helper.write_text(
            'prefix=tools/codex\ncontract="$prefix/versions.env"\nsource "$contract"\n',
            encoding="utf-8",
        )
        workflow = self.root / ".github/workflows/security.yml"
        original = workflow.read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract"
        self.assertIn(marker, original)
        commands = (
            "bash tools/load-contract.md",
            "/usr/bin/bash -e ./tools/load-contract.md",
            "env dash 'tools/load-contract.md'",
            'command sh "tools/load-contract.md"',
            "bash --noprofile tools/load-contract.md",
            "bash --noprofile --norc tools/load-contract.md",
            "/usr/bin/bash -e --noprofile ./tools/load-contract.md",
            "env dash --posix tools/load-contract.md",
            "command sh -- tools/load-contract.md",
            "bash -O extglob tools/load-contract.md",
            "bash --rcfile tools/ignored.rc tools/load-contract.md",
        )
        try:
            for command in commands:
                with self.subTest(command=command):
                    workflow.write_text(
                        original.replace(
                            marker,
                            "      - name: Run unreviewed script\n"
                            f"        run: {command}\n" + marker,
                            1,
                        ),
                        encoding="utf-8",
                    )
                    failures = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "tools/load-contract.md: unreviewed local "
                            "shell source/evaluation" in failure
                            for failure in failures
                        ),
                        failures,
                    )

            relay = self.root / "tools/relay.custom"
            relay.write_text("bash tools/load-contract.md\n", encoding="utf-8")
            workflow.write_text(
                original.replace(
                    marker,
                    "      - name: Run nested unreviewed script\n"
                    "        run: bash tools/relay.custom\n" + marker,
                    1,
                ),
                encoding="utf-8",
            )
            failures = gates.check(self.root)
            self.assertTrue(
                any(
                    "tools/load-contract.md: unreviewed local "
                    "shell source/evaluation" in failure
                    for failure in failures
                ),
                failures,
            )
        finally:
            workflow.write_text(original, encoding="utf-8")
            (self.root / "tools/relay.custom").unlink(missing_ok=True)
            helper.unlink()
        self.assertEqual(gates.check(self.root), [])

    def test_case_arm_sources_in_interpreter_invoked_helpers_are_rejected(self):
        helper = self.root / "tools/load-contract.md"
        helper.parent.mkdir(parents=True, exist_ok=True)
        workflow = self.root / ".github/workflows/security.yml"
        original = workflow.read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract"
        self.assertIn(marker, original)
        try:
            workflow.write_text(
                original.replace(
                    marker,
                    "      - name: Execute shell case helper\n"
                    "        run: bash tools/load-contract.md\n" + marker,
                    1,
                ),
                encoding="utf-8",
            )
            for command in (
                'case x in x) source "$contract" ;; esac',
                'case x in x). "$contract" ;; esac',
                'case x in x) command source "$contract" ;; esac',
                'if false; then :; else source "$contract"; fi',
                'if false; then :; else . "$contract"; fi',
                'if false; then :; else eval "source $contract"; fi',
            ):
                with self.subTest(command=command):
                    case_payload = (
                        'prefix=tools/codex\ncontract="$prefix/versions.env"\n'
                    )
                    helper.write_text(f"{case_payload}{command}\n", encoding="utf-8")
                    failures = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "tools/load-contract.md: unreviewed local" in failure
                            for failure in failures
                        ),
                        failures,
                    )
        finally:
            workflow.write_text(original, encoding="utf-8")
            helper.unlink(missing_ok=True)
        self.assertEqual(gates.check(self.root), [])

    def test_composite_action_cannot_hide_contract_source(self):
        action = self.root / ".github/actions/unreviewed/action.yml"
        action.parent.mkdir(parents=True, exist_ok=True)
        for command in (
            "source tools/codex/versions.env",
            "'source \"$TOOLCHAIN\"'",
            '"source $TOOLCHAIN"',
            "'eval \"$TOOLCHAIN\"'",
        ):
            with self.subTest(command=command):
                action.write_text(
                    "name: unsafe\nruns:\n  using: composite\n  steps:\n"
                    "    - shell: bash\n"
                    f"      run: {command}\n",
                    encoding="utf-8",
                )
                self.assertTrue(
                    any("unreviewed local" in error for error in gates.check(self.root))
                )
        action.unlink()
        self.assertEqual(gates.check(self.root), [])

    def test_reviewed_local_contract_loads_must_preserve_immediate_guards(self):
        scripts = (
            (
                "scripts/preflight_codex_environment.sh",
                'toolchain_values="$(python3 -I -S tools/check_toolchain_env.py --values "$VERSION_CONTRACT")"',
            ),
            (
                "scripts/setup_codex_environment.sh",
                'toolchain_values="$(python3 -I -S tools/check_toolchain_env.py --values "$VERSION_CONTRACT")"',
            ),
        )
        for script, _ in scripts:
            target = self.root / script
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / script, target)
        self.assertEqual(gates.check(self.root), [])
        for script, guard in scripts:
            target = self.root / script
            source = target.read_text(encoding="utf-8")
            self.assertEqual(source.count(guard), 1)
            try:
                target.write_text(source.replace(guard, "true", 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "toolchain data load must immediately follow validation"
                        in error
                        for error in errors
                    ),
                    errors,
                )
            finally:
                target.write_text(source, encoding="utf-8")
            self.assertEqual(gates.check(self.root), [])

    def test_canonical_initializer_guard_precedes_package_imports(self):
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        guard = (
            "          if [ -e tools/__init__.py ] || [ -L tools/__init__.py ]; then\n"
        )
        self.assertEqual(original.count(guard), 1)
        self.assertLess(
            original.index(guard),
            original.index(
                "          /usr/bin/python3 -I -S tools/check_validation_gates.py"
            ),
        )
        self.assertLess(
            original.index(guard),
            original.index("      - name: Check tracked format classification"),
        )
        self.assertEqual(gates.check(self.root), [])
        path.write_text(original.replace(guard, "          :\n", 1), encoding="utf-8")
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "canonical CI missing mandatory publisher authority step" in e
                for e in errors
            ),
            errors,
        )

    def test_nonempty_validation_cannot_be_omitted(self):
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        assert_line = "          " + gates.TOOLCHAIN_VALUES_NONEMPTY + "\n"
        self.assertEqual(original.count(assert_line), 1)
        path.write_text(
            original.replace(assert_line, "          :\n", 1), encoding="utf-8"
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "unsafe toolchain execution or missing validated data load" in error
                for error in errors
            ),
            errors,
        )
        path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_variable_shell_invocations_cannot_preempt_toolchain_validation(self):
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract\n"
        self.assertIn(marker, original)
        self.assertTrue(gates.toolchain_data_loads_guarded(original, require_load=True))
        for command in (
            'bash "$TOOLCHAIN"',
            'sh "$TOOLCHAIN"',
            'dash "$TOOLCHAIN"',
            '/bin/dash "$TOOLCHAIN"',
            'zsh "$TOOLCHAIN"',
            'ksh "$TOOLCHAIN"',
            'ash "$TOOLCHAIN"',
            'mksh "$TOOLCHAIN"',
            '/usr/bin/bash "$TOOLCHAIN"',
            'command bash "$TOOLCHAIN"',
            'env bash "$TOOLCHAIN"',
            'bash -- "$TOOLCHAIN"',
            'bash -e "$TOOLCHAIN"',
            'bash "$(printf %s tools/codex/versions.env)"',
            "bash tools/codex/versions.env",
            'if bash "$TOOLCHAIN"; then echo unsafe; fi',
        ):
            with self.subTest(command=command):
                injected = (
                    "      - name: Attempt unchecked shell execution\n"
                    "        env:\n"
                    "          TOOLCHAIN: tools/codex/versions.env\n"
                    "        run: |\n"
                    f"          {command}\n"
                )
                changed = original.replace(marker, injected + marker, 1)
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(changed, require_load=True),
                    command,
                )
                path.write_text(changed, encoding="utf-8")
                self.assertTrue(
                    any(
                        "unsafe toolchain execution or missing validated data load"
                        in error
                        for error in gates.check(self.root)
                    ),
                    command,
                )
        path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_continued_sources_and_direct_variable_execution_are_rejected(self):
        path = self.root / ".github/workflows/security.yml"
        original = path.read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract\n"
        self.assertEqual(original.count(marker), 1)
        self.assertTrue(gates.toolchain_data_loads_guarded(original, require_load=True))
        attacks = (
            '          sour\\\n          ce "$TOOLCHAIN"\n',
            '          sou\\\n          rce "$TOOLCHAIN"\n',
            '          "$TOOLCHAIN"\n',
            '          command "$TOOLCHAIN"\n',
            '          exec "$TOOLCHAIN"\n',
            '          true; "$TOOLCHAIN"\n',
            '          if "$TOOLCHAIN"; then :; fi\n',
        )
        for attack in attacks:
            with self.subTest(attack=attack):
                injected = (
                    "      - name: Attempt unchecked contract execution\n"
                    "        env:\n"
                    "          TOOLCHAIN: tools/codex/versions.env\n"
                    "        run: |\n" + attack
                )
                changed = original.replace(marker, injected + marker, 1)
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(changed, require_load=True),
                    attack,
                )
                path.write_text(changed, encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "unsafe toolchain execution or missing validated data load" in x
                        for x in errors
                    ),
                    errors,
                )
        path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_quoted_inline_run_cannot_execute_before_toolchain_validation(self):
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        marker = "      - name: Load repository toolchain contract\n"
        self.assertEqual(original.count(marker), 1)
        self.assertTrue(gates.toolchain_data_loads_guarded(original, require_load=True))
        for run in (
            "        run: 'source $TOOLCHAIN'",
            '        run: "source $TOOLCHAIN"',
            "        run: 'bash \"$TOOLCHAIN\"'",
            "        run: 'printf harmless'",
            "      - run: 'source $TOOLCHAIN'",
        ):
            with self.subTest(run=run):
                if run.startswith("      - "):
                    inserted = (
                        f"{run}\n"
                        "        env:\n"
                        "          TOOLCHAIN: tools/codex/versions.env\n"
                    )
                else:
                    inserted = (
                        "      - name: Attempt quoted inline execution\n"
                        "        env:\n"
                        "          TOOLCHAIN: tools/codex/versions.env\n"
                        f"{run}\n"
                    )
                changed = original.replace(marker, inserted + marker, 1)
                self.assertFalse(
                    gates.toolchain_data_loads_guarded(changed, require_load=True),
                    run,
                )
                path.write_text(changed, encoding="utf-8")
                self.assertTrue(
                    any(
                        "unsafe toolchain execution or missing validated data load"
                        in error
                        for error in gates.check(self.root)
                    ),
                    run,
                )
        path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_folded_run_cannot_preempt_toolchain_validation(self):
        workflows = (
            (
                ".github/workflows/ci.yml",
                "      - name: Load repository toolchain contract\n",
            ),
            (
                ".github/workflows/v05-executor-verifier-vm.yml",
                "      - name: Assert exact source and load toolchain contract\n",
            ),
        )
        for workflow, marker in workflows:
            path = self.root / workflow
            original = path.read_text(encoding="utf-8")
            self.assertEqual(original.count(marker), 1)
            self.assertTrue(
                gates.toolchain_data_loads_guarded(original, require_load=True)
            )
            for command in ("source", "bash"):
                with self.subTest(workflow=workflow, command=command):
                    injected = (
                        "      - name: Unreviewed folded source\n"
                        "        env:\n"
                        "          TOOLCHAIN: tools/codex/versions.env\n"
                        "        run: >-\n"
                        f"          {command}\n"
                        '          "$TOOLCHAIN"\n'
                    )
                    changed = original.replace(marker, injected + marker, 1)
                    self.assertFalse(
                        gates.toolchain_data_loads_guarded(changed, require_load=True)
                    )

                    path.write_text(changed, encoding="utf-8")
                    self.assertTrue(
                        any(
                            "unsafe toolchain execution or missing validated data load"
                            in error
                            for error in gates.check(self.root)
                        )
                    )
            path.write_text(original, encoding="utf-8")
        path = self.root / workflows[1][0]
        original = path.read_text(encoding="utf-8")
        approved = "          -p linura-verifier-systemd\n"
        self.assertEqual(original.count(approved), 1)
        changed = original.replace(
            approved, approved + '          source\n          "$TOOLCHAIN"\n', 1
        )
        path.write_text(changed, encoding="utf-8")
        self.assertFalse(gates.toolchain_data_loads_guarded(changed, require_load=True))
        path.write_text(original, encoding="utf-8")

        relative = ".github/workflows/applicable-qualification.yml"
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / ".github/workflows/applicable-qualification.yml", path)
        original = path.read_text(encoding="utf-8")
        self.assertTrue(
            gates.toolchain_data_loads_guarded(
                original, require_load=True, workflow_name=relative
            )
        )
        approved = "          --token-env GITHUB_TOKEN\n"
        self.assertEqual(original.count(approved), 1)
        changed = original.replace(
            approved, approved + '          source\n          "$TOOLCHAIN"\n', 1
        )
        path.write_text(changed, encoding="utf-8")
        self.assertFalse(
            gates.toolchain_data_loads_guarded(
                changed, require_load=True, workflow_name=relative
            )
        )
        path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_codex_initializer_guard_precedes_tooling_imports(self):
        path = self.root / ".github/workflows/codex-environment.yml"
        original = path.read_text(encoding="utf-8")
        guard = (
            "          if [ -e tools/__init__.py ] || [ -L tools/__init__.py ]; then\n"
        )
        imports = "          python3 -m unittest discover -s tests/tooling "
        self.assertEqual(original.count(guard), 1)
        self.assertLess(original.index(guard), original.index(imports))
        self.assertEqual(gates.check(self.root), [])
        path.write_text(original.replace(guard, "          :\n", 1), encoding="utf-8")
        errors = gates.check(self.root)
        self.assertTrue(
            any("codex: pre-import tooling guard missing" in e for e in errors),
            errors,
        )

    def test_tools_initializer_cannot_preempt_toolchain_validation(self):
        target = self.root / "tools/__init__.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "raise RuntimeError('must never execute before validator')\n",
            encoding="utf-8",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any("tools package initializer must not run" in error for error in errors),
            errors,
        )

    def test_validation_gate_tests_run_before_heavy_bootstrap(self):
        cases = (
            (
                ".github/workflows/ci.yml",
                "Verify validation-gate tests before builds",
                "Install pinned Rust toolchain",
            ),
            (
                ".github/workflows/codex-environment.yml",
                "Verify validation-gate tests before bootstrap",
                "Prepare isolated environment",
            ),
        )
        for workflow, label, later in cases:
            with self.subTest(workflow=workflow):
                source = (self.root / workflow).read_text(encoding="utf-8")
                marker = f"      - name: {label}\n"
                self.assertEqual(source.count(marker), 1)
                step = source.split(marker, 1)[1].split("      - name:", 1)[0]
                self.assertIn("        run: |\n", step)
                self.assertIn("          set -euo pipefail\n", step)
                self.assertIn(
                    "python3 -m unittest discover -s tests/tooling "
                    "-p 'test_validation_gates.py'",
                    step,
                )
                for test_name in (
                    "reviewed_local_contract_loads",
                    "transitive_local_shell_sourcing",
                    "dynamic_shell",
                    "toolchain_preload",
                    "composite_action_cannot_hide_contract_source",
                    "checked_in_contract",
                    "fixture_contract",
                    "validation_gate_tests_run_before_heavy_bootstrap",
                ):
                    self.assertIn(f"-k {test_name}", step)
                self.assertLess(
                    source.index(marker), source.index(f"      - name: {later}")
                )
                self.assertEqual(gates.check(self.root), [])

    def test_checked_in_contract(self):
        self.assertEqual(gates.check(ROOT), [])

    def test_fixture_contract(self):
        self.assertEqual(gates.check(self.root), [])

    def test_quoted_control_keys_cannot_disable_required_jobs(self):
        for job, workflow in (
            *gates.MANDATORY.items(),
            ("fresh-environment", gates.SPECIALIZED["codex"][0]),
        ):
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            marker = "  " + job + ":\n"
            self.assertIn(marker, original)
            for directive in (
                '"if": false',
                "'if': false",
                '"continue-on-error": true',
                "'needs': impossible-prerequisite",
            ):
                with self.subTest(job=job, directive=directive):
                    target.write_text(
                        original.replace(marker, marker + "    " + directive + "\n", 1),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            (
                                "mandatory job must be unconditional"
                                if job in gates.MANDATORY
                                else "required qualification job cannot be skipped"
                                if "needs" not in directive
                                else "required qualification job has unapproved dependencies"
                            )
                            in error
                            for error in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_encoded_job_controls_cannot_skip_native_or_codex_gates(self):
        jobs = [
            *gates.MANDATORY.items(),
            ("fresh-environment", gates.SPECIALIZED["codex"][0]),
        ]
        for job, workflow in jobs:
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            marker = "  " + job + ":\n"
            self.assertIn(marker, original)
            for key in (
                '"\\u0069f"',
                '"\\x69f"',
                '"\\U00000069f"',
                '"\\u0063ontinue-on-error"',
            ):
                with self.subTest(job=job, key=key):
                    value = "true" if "ontinue" in key else "false"
                    target.write_text(
                        original.replace(
                            marker, marker + "    " + key + ": " + value + "\n", 1
                        ),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    if "\\x" in key or "\\U" in key:
                        self.assertTrue(
                            any("unsafe workflow mapping syntax" in e for e in errors),
                            errors,
                        )
                    else:
                        expected = (
                            "mandatory job must be unconditional"
                            if job in gates.MANDATORY
                            else "required qualification job cannot be skipped"
                        )
                        self.assertTrue(any(expected in e for e in errors), errors)
            target.write_text(original, encoding="utf-8")

    def test_unicode_escaped_step_condition_cannot_skip_canonical_checks(self):
        self.change(
            ".github/workflows/ci.yml",
            "      - name: Run canonical Linura checks\n",
            '      - name: Run canonical Linura checks\n        "\\u0069f": false\n',
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "missing unconditional executable step: "
                "Run canonical Linura checks" in e
                for e in errors
            ),
            errors,
        )

    def test_unicode_escaped_dependencies_and_event_filters_are_audited(self):
        workflow = ".github/workflows/ci.yml"
        target = self.root / workflow
        original = target.read_text(encoding="utf-8")
        cases = (
            (
                "  canonical-check:\n",
                '  canonical-check:\n    "\\u006eeeds": missing-job\n',
                "mandatory job must be unconditional",
            ),
            (
                "permissions:\n",
                '"\\u0064efaults": {run: {shell: "bash -c \'exit 0\' {0}"}}\n'
                "permissions:\n",
                "run defaults may bypass mandatory",
            ),
            (
                "  pull_request:\n",
                '  pull_request:\n    "\\u0062ranches": [never]\n',
                "must run on every PR",
            ),
        )
        for before, after, expected in cases:
            with self.subTest(control=expected):
                self.assertIn(before, original)
                target.write_text(original.replace(before, after, 1), encoding="utf-8")
                self.assertTrue(
                    any(expected in e for e in gates.check(self.root)),
                    gates.check(self.root),
                )
        target.write_text(original, encoding="utf-8")

    def test_encoded_quoted_mapping_and_yaml_merges_fail_closed(self):
        path = ".github/workflows/codex-environment.yml"
        target = self.root / path
        original = target.read_text(encoding="utf-8")
        cases = (
            ("  fresh-environment:\n", '  fresh-environment:\n    "\\x69f": false\n'),
            (
                "  fresh-environment:\n",
                "  fresh-environment:\n    <<: *inherited-skip\n",
            ),
            ("  fresh-environment:\n", "  fresh-environment:\n    &gate if: false\n"),
            ("  fresh-environment:\n", "  fresh-environment:\n    *gate: false\n"),
            ("  fresh-environment:\n", "  fresh-environment:\n    !!str if: false\n"),
            (
                "  fresh-environment:\n",
                '  fresh-environment:\n    ? "\\u0069f"\n    : false\n',
            ),
        )
        for before, after in cases:
            with self.subTest(injected=after):
                self.assertIn(before, original)
                target.write_text(original.replace(before, after, 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any("unsafe workflow mapping syntax" in e for e in errors), errors
                )
        target.write_text(original, encoding="utf-8")

    def test_encoded_uses_key_cannot_replace_triggering_checkout(self):
        path = ".github/workflows/codex-environment.yml"
        target = self.root / path
        original = target.read_text(encoding="utf-8")
        marker = "      - name: Prepare isolated environment\n"
        self.assertIn(marker, original)
        injected = '      - "\\u0075ses": actions/checkout@main\n' + marker
        target.write_text(original.replace(marker, injected, 1), encoding="utf-8")
        # An escaped key is valid YAML. It must decode to a real "uses" key,
        # then the exact-source guard must reject the second checkout.
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "codex: must checkout triggering revision without a ref override" in e
                for e in errors
            ),
            errors,
        )

    def test_block_scalar_actions_cannot_hide_a_second_checkout(self):
        workflows = (
            *gates.MANDATORY.values(),
            gates.SPECIALIZED["codex"][0],
            gates.SPECIALIZED["vm"][0],
            ".github/workflows/v010-shell-runtime-qualification.yml",
        )
        checkout = (
            "      - uses: actions/checkout@"
            "3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        )
        for workflow in workflows:
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            self.assertIn(checkout, original)
            # Insert *after* the original checkout and its with: block: this
            # is valid YAML and could otherwise replace the verified source.
            start = original.index(checkout) + len(checkout)
            insertion = original.index("\n      - ", start) + 1
            for directive in (
                "uses: >-",
                "uses: |-",
                "uses : >2-",
                '"uses": |+',
                '"\\u0075ses": >-',
            ):
                with self.subTest(workflow=workflow, directive=directive):
                    extra = (
                        "      - " + directive + "\n"
                        "          actions/checkout@"
                        "3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                        "        with: { ref: main }\n"
                    )
                    target.write_text(
                        original[:insertion] + extra + original[insertion:],
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any("unsafe workflow mapping syntax" in e for e in errors),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_noncanonical_action_value_headers_fail_closed(self):
        for directive in (
            "uses: !!str >-",
            "uses: &checkout >-",
            "uses: *checkout",
            "uses:",
            '"\\u0075ses": &checkout >-',
        ):
            with self.subTest(directive=directive):
                source = (
                    "jobs:\n  probe:\n    steps:\n      - " + directive + "\n"
                    "          actions/checkout@"
                    "3d3c42e5aac5ba805825da76410c181273ba90b1\n"
                )
                with self.assertRaisesRegex(
                    ValueError, "noncanonical action references"
                ):
                    gates.normalize_workflow_keys(source)

    def test_workflow_literal_block_is_not_interpreted_as_yaml_mapping(self):
        source = (
            "jobs:\n  probe:\n    run: |\n"
            '      "\\u0069f": false\n'
            '      "<<": "\\x69f"\n'
        )
        self.assertEqual(gates.normalize_workflow_keys(source), source)

    def test_spaced_yaml_controls_cannot_skip_required_jobs(self):
        required = [*gates.MANDATORY.items()]
        required.extend(
            (required_job, workflow)
            for name, (workflow, _) in gates.SPECIALIZED.items()
            for required_job in gates.SPECIALIZED_REQUIRED_JOBS[name]
        )
        for job, workflow in required:
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            marker = "  " + job + ":\n"
            self.assertIn(marker, original)
            for directive in ("if : false", "continue-on-error : true"):
                with self.subTest(job=job, directive=directive):
                    target.write_text(
                        original.replace(marker, marker + "    " + directive + "\n", 1),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    expected = (
                        "mandatory job must be unconditional"
                        if job in gates.MANDATORY
                        else "required qualification job cannot be skipped"
                    )
                    self.assertTrue(any(expected in e for e in errors), errors)
            target.write_text(original, encoding="utf-8")

    def test_spaced_yaml_step_controls_cannot_skip_canonical_checks(self):
        workflow = ".github/workflows/ci.yml"
        target = self.root / workflow
        original = target.read_text(encoding="utf-8")
        marker = "      - name: Run canonical Linura checks\n"
        self.assertIn(marker, original)
        for directive in ("if : false", "continue-on-error : true"):
            with self.subTest(directive=directive):
                target.write_text(
                    original.replace(marker, marker + "        " + directive + "\n", 1),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "missing unconditional executable step: Run canonical Linura checks"
                        in e
                        for e in errors
                    ),
                    errors,
                )
        target.write_text(original, encoding="utf-8")

    def test_spaced_checkout_and_shell_keys_cannot_bypass_guards(self):
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        checkout = (
            "      - uses: actions/checkout@"
            "3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        )
        self.assertIn(checkout, original)
        for replacement in (
            checkout + "      - uses : actions/checkout@main\n",
            checkout + "        with : { ref: main }\n",
        ):
            with self.subTest(checkout=replacement):
                path.write_text(
                    original.replace(checkout, replacement, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any("must checkout triggering revision" in e for e in errors),
                    errors,
                )
        marker = "      - name: Run canonical Linura checks\n"
        self.assertIn(marker, original)
        path.write_text(
            original.replace(
                marker, marker + "        shell : bash -c 'exit 0' {0}\n", 1
            ),
            encoding="utf-8",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "missing unconditional executable step: Run canonical Linura checks"
                in e
                for e in errors
            ),
            errors,
        )
        path.write_text(original, encoding="utf-8")

    def test_normalization_preserves_literal_shell_and_comment_text(self):
        source = (
            "jobs:\n  safe:\n    if   : false # comment\n"
            "    run: |\n      if : shell text\n      uses : not an action\n"
            "      # needs : preserved\n"
        )
        expected = source.replace("    if   : false", "    if: false")
        self.assertEqual(gates.normalize_workflow_keys(source), expected)

    def test_weekly_security_scans_cannot_be_removed_or_silently_rescheduled(self):
        for job, workflow, cron in (
            ("dependency-audit", ".github/workflows/security.yml", "17 4 * * 1"),
            ("analyze", ".github/workflows/codeql.yml", "41 3 * * 3"),
        ):
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            marker = '  schedule:\n    - cron: "' + cron + '"\n'
            self.assertIn(marker, original)
            for replacement in (
                "",
                "  schedule:\n",
                '  schedule:\n    - cron: "0 0 * * 0"\n',
            ):
                with self.subTest(job=job, replacement=replacement):
                    target.write_text(
                        original.replace(marker, replacement, 1), encoding="utf-8"
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            job
                            + ": must retain reviewed independent weekly scheduled scan"
                            in e
                            for e in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_quoted_step_condition_cannot_skip_canonical_checks(self):
        self.change(
            ".github/workflows/ci.yml",
            "      - name: Run canonical Linura checks\n",
            '      - name: Run canonical Linura checks\n        "if": false\n',
        )
        self.assertTrue(
            any(
                "missing unconditional executable step: Run canonical Linura checks"
                in error
                for error in gates.check(self.root)
            )
        )

    def test_quoted_inherited_defaults_cannot_hide_noop_shell(self):
        for job, workflow in (
            *gates.MANDATORY.items(),
            ("codex", gates.SPECIALIZED["codex"][0]),
        ):
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            target.write_text(
                '"defaults": {run: {shell: "bash -c \'exit 0\' {0}"}}\n' + original,
                encoding="utf-8",
            )
            with self.subTest(job=job):
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "run defaults may bypass mandatory" in e
                        if job in gates.MANDATORY
                        else "inherited run defaults may bypass required steps" in e
                        for e in errors
                    ),
                    errors,
                )
            target.write_text(original, encoding="utf-8")

    def test_codex_main_push_branch_cannot_be_disabled(self):
        self.change(
            ".github/workflows/codex-environment.yml",
            "  push:\n    branches: [main]\n",
            "  push:\n    branches: [never]\n",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any("main-push trigger must target main" in e for e in errors), errors
        )

    def test_codex_main_push_must_include_critical_sources(self):
        path = self.root / ".github/workflows/codex-environment.yml"
        source = path.read_text(encoding="utf-8")
        prefix, suffix = source.split("  push:\n", 1)
        push, rest = suffix.split("  workflow_dispatch:\n", 1)
        target = '      - "tools/check_validation_gates.py"\n'
        self.assertIn(target, push)
        path.write_text(
            prefix
            + "  push:\n"
            + push.replace(target, "", 1)
            + "  workflow_dispatch:\n"
            + rest,
            encoding="utf-8",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any("main-push routing must cover critical sources" in e for e in errors),
            errors,
        )

    def test_codex_required_steps_cannot_be_skipped_or_fail_open(self):
        path = ".github/workflows/codex-environment.yml"
        target = self.root / path
        original = target.read_text(encoding="utf-8")
        for label, _ in gates.CODEX_REQUIRED_STEPS:
            marker = "      - name: " + label + "\n"
            self.assertIn(marker, original)
            for directive in (
                "if: false",
                "continue-on-error: true",
                "shell: bash -c 'exit 0' {0}",
            ):
                with self.subTest(step=label, directive=directive):
                    target.write_text(
                        original.replace(
                            marker, marker + "        " + directive + "\n", 1
                        ),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "Codex required step must execute: " + label in e
                            for e in errors
                        ),
                        errors,
                    )
        target.write_text(original, encoding="utf-8")

    def test_codex_inherited_shell_defaults_cannot_bypass_verification(self):
        path = self.root / ".github/workflows/codex-environment.yml"
        original = path.read_text(encoding="utf-8")
        cases = (
            (
                "workflow mapping",
                "permissions:\n",
                "defaults:\n  run:\n    shell: bash -c 'exit 0' {0}\n\npermissions:\n",
            ),
            (
                "workflow inline",
                "permissions:\n",
                "defaults: {run: {shell: \"bash -c 'exit 0' {0}\"}}\n\npermissions:\n",
            ),
            (
                "job mapping",
                "    runs-on: ubuntu-24.04\n",
                "    defaults:\n      run:\n        shell: bash -c 'exit 0' {0}\n"
                "    runs-on: ubuntu-24.04\n",
            ),
            (
                "job inline",
                "    runs-on: ubuntu-24.04\n",
                "    defaults: {run: {shell: \"bash -c 'exit 0' {0}\"}}\n"
                "    runs-on: ubuntu-24.04\n",
            ),
        )
        for case, before, after in cases:
            with self.subTest(case=case):
                self.assertIn(before, original)
                path.write_text(original.replace(before, after, 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "codex: inherited run defaults may bypass required steps" in e
                        for e in errors
                    ),
                    errors,
                )
        path.write_text(original, encoding="utf-8")

    def test_codex_verification_cannot_exit_before_full_gate(self):
        self.change(
            ".github/workflows/codex-environment.yml",
            "          PATH=/usr/bin:/bin bash scripts/preflight_codex_environment.sh --full",
            "          exit 0\n"
            "          PATH=/usr/bin:/bin bash scripts/preflight_codex_environment.sh --full",
        )
        self.assertTrue(
            any(
                "Codex verification must execute the complete reviewed task-time gate"
                in e
                for e in gates.check(self.root)
            )
        )

    def test_codex_checkout_must_use_triggering_revision(self):
        path = self.root / ".github/workflows/codex-environment.yml"
        original = path.read_text(encoding="utf-8")
        checkout = (
            "      - uses: actions/checkout@"
            "3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
        )
        self.assertIn(checkout, original)
        cases = (
            ("inline ref override", checkout + "        with: { ref: main }\n"),
            ("nested ref override", checkout + "        with:\n          ref: main\n"),
            ("second checkout", checkout + checkout),
            ("skipped checkout", checkout + "        if: false\n"),
            (
                "mutable checkout",
                checkout.replace("3d3c42e5aac5ba805825da76410c181273ba90b1", "main"),
            ),
        )
        for scenario, replacement in cases:
            with self.subTest(scenario=scenario):
                path.write_text(
                    original.replace(checkout, replacement, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "codex: must checkout triggering revision" in e for e in errors
                    ),
                    errors,
                )
        path.write_text(original, encoding="utf-8")

    def test_quoted_or_named_second_checkout_cannot_replace_revision(self):
        workflows = dict(gates.MANDATORY)
        workflows["codex"] = ".github/workflows/codex-environment.yml"
        sha = "3d3c42e5aac5ba805825da76410c181273ba90b1"
        bare_checkout = "      - uses: actions/checkout@" + sha + " # v7.0.1\n"
        replacements = (
            (
                "double-quoted",
                '      - uses: "actions/checkout@'
                + sha
                + '"\n        with:\n          ref: main\n',
            ),
            (
                "single-quoted",
                "      - uses: 'actions/checkout@"
                + sha
                + "'\n        with:\n          ref: main\n",
            ),
            (
                "named checkout",
                "      - name: Replace triggering source\n"
                '        uses: "actions/checkout@'
                + sha
                + '"\n        with:\n          ref: main\n',
            ),
        )
        for job, workflow in workflows.items():
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            # Keep the canonical checkout's existing with: block attached
            # to the first checkout before inserting the second step.
            insertion = (
                "          fetch-depth: 0\n"
                if job == "canonical-check"
                else bare_checkout
            )
            self.assertIn(insertion, original)
            for scenario, second in replacements:
                with self.subTest(job=job, scenario=scenario):
                    target.write_text(
                        original.replace(insertion, insertion + second, 1),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            job + ": must checkout triggering revision" in e
                            for e in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_escaped_checkout_action_cannot_replace_triggering_revision(self):
        workflows = dict(gates.MANDATORY)
        workflows["codex"] = ".github/workflows/codex-environment.yml"
        workflows["vm"] = ".github/workflows/vm-acceptance.yml"
        workflows["v010"] = ".github/workflows/v010-qualification.yml"
        workflows["reusable-v010"] = (
            ".github/workflows/v010-shell-runtime-qualification.yml"
        )
        sha = "3d3c42e5aac5ba805825da76410c181273ba90b1"
        for job, workflow in workflows.items():
            target = self.root / workflow
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / workflow, target)
            original = target.read_text(encoding="utf-8")
            checkout = "actions/checkout@" + sha
            self.assertIn(checkout, original)
            for encoded in (
                '"actions/check\\u006fut@' + sha + '"',
                '"actions\\/checkout@' + sha + '"',
                "'actions/checkout@" + sha + "'",
            ):
                with self.subTest(job=job, action=encoded):
                    # Place the overriding checkout *after* the existing one.
                    marker = re.search(
                        r"(?m)^([ ]+)- uses: actions/checkout@" + sha + r"[^\n]*\n",
                        original,
                    )
                    self.assertIsNotNone(marker)
                    assert marker is not None
                    indent = marker.group(1)
                    injected = (
                        indent
                        + "- name: Replace checked-out source\n"
                        + indent
                        + "  uses: "
                        + encoded
                        + "\n"
                        + indent
                        + "  with:\n"
                        + indent
                        + "    ref: main\n"
                    )
                    # Insert before the next step, keeping the first
                    # checkout's with: block attached to its own action.
                    following = re.search(
                        r"(?m)^" + re.escape(indent) + r"- ",
                        original[marker.end() :],
                    )
                    self.assertIsNotNone(following)
                    assert following is not None
                    pos = marker.end() + following.start()
                    target.write_text(
                        original[:pos] + injected + original[pos:],
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "checkout triggering revision" in e
                            or "exact-source executable binding" in e
                            for e in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_malformed_quoted_action_is_rejected_without_guessing(self):
        source = (
            'jobs:\n  sample:\n    steps:\n      - uses: "actions/check\\x6fut@main"\n'
        )
        with self.assertRaisesRegex(ValueError, "action reference escape"):
            gates.normalize_workflow_keys(source)

    def test_decoded_action_scalar_is_canonical_for_checkout_audit(self):
        source = (
            "jobs:\n  sample:\n    steps:\n"
            '      - uses: "actions/check\\u006fut@abc" # a checkout\n'
            "      - uses: 'actions/checkout@def'\n"
        )
        output = gates.normalize_workflow_keys(source)
        self.assertIn("      - uses: actions/checkout@abc # a checkout\n", output)
        self.assertIn("      - uses: actions/checkout@def\n", output)

    def test_flow_style_steps_cannot_hide_second_checkout(self):
        # Flow-style mappings are legal GitHub YAML, but all protected
        # qualification jobs use audited block-style steps exclusively.
        workflows = dict(gates.MANDATORY)
        workflows["codex"] = ".github/workflows/codex-environment.yml"
        sha = "3d3c42e5aac5ba805825da76410c181273ba90b1"
        bare_checkout = "      - uses: actions/checkout@" + sha + " # v7.0.1\n"
        cases = (
            (
                "flow checkout with ref",
                '      - {uses: "actions/checkout@' + sha + '", with: {ref: main}}\n',
            ),
            (
                "flow checkout with name",
                '      - {name: "Replace source", uses: "actions/checkout@'
                + sha
                + '", with: {ref: main}}\n',
            ),
            (
                "flow checkout without ref",
                '      - {uses: "actions/checkout@' + sha + '"}\n',
            ),
        )
        for job, workflow in workflows.items():
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            insertion = (
                "          fetch-depth: 0\n"
                if job == "canonical-check"
                else bare_checkout
            )
            self.assertIn(insertion, original)
            for scenario, injected in cases:
                with self.subTest(job=job, scenario=scenario):
                    target.write_text(
                        original.replace(insertion, insertion + injected, 1),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            job + ": must checkout triggering revision" in error
                            for error in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_codeql_preserves_all_four_required_languages(self):
        path = self.root / ".github/workflows/codeql.yml"
        original = path.read_text(encoding="utf-8")
        self.assertIn("languages: rust,javascript-typescript,c-cpp,python", original)
        self.assertEqual(gates.check(self.root), [])
        for replacement in (
            "languages: rust",
            "languages: javascript-typescript",
            "languages: rust,javascript-typescript,python",
            "languages: rust,javascript-typescript,c-cpp",
            "languages: javascript-typescript,c-cpp,python",
            "languages: rust,c-cpp,python",
            "languages: rust,javascript-typescript",
            "languages: javascript-typescript,rust",
        ):
            with self.subTest(replacement=replacement):
                path.write_text(
                    original.replace(
                        "languages: rust,javascript-typescript,c-cpp,python",
                        replacement,
                        1,
                    ),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "CodeQL initialization must configure exactly Rust, JavaScript, C/C++ and Python with build-mode none"
                        in error
                        for error in errors
                    ),
                    errors,
                )
        path.write_text(original, encoding="utf-8")

    def test_publisher_authority_tests_cannot_be_removed_or_weakened_in_canonical_ci(
        self,
    ):
        """Canonical CI itself must preserve the independent App tests.

        The publisher-specific workflow is path-filtered, so merely testing
        its own YAML does not protect a CI-only malicious workflow edit.
        """
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])
        pin = "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"
        mutations = (
            (
                "remove pinned setup",
                "      - name: Install pinned Node runtime for trusted publisher tests",
                "      - name: Publisher runtime disabled",
            ),
            ("replace pinned action", pin, "actions/setup-node@main"),
            (
                "downgrade reviewed pin",
                pin,
                "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020",
            ),
            (
                "use unreviewed Node",
                "          node-version: '22.23.3'",
                "          node-version: '22.16.0'",
            ),
            (
                "skip runtime",
                "      - name: Install pinned Node runtime for trusted publisher tests\n",
                "      - name: Install pinned Node runtime for trusted publisher tests\n"
                "        if: false\n",
            ),
            (
                "disable tests",
                "      - name: Validate trusted qualification publisher in canonical CI\n",
                "      - name: Validate trusted qualification publisher in canonical CI\n"
                "        if: false\n",
            ),
            (
                "permit false success",
                "      - name: Validate trusted qualification publisher in canonical CI\n",
                "      - name: Validate trusted qualification publisher in canonical CI\n"
                "        continue-on-error: true\n",
            ),
            (
                "remove suite",
                '          /usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 node --test services/qualification-publisher/test/*.test.mjs',
                "          echo 'suite not run'",
            ),
            (
                "exit early",
                '          /usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 node --check services/qualification-publisher/server.mjs',
                "          exit 0",
            ),
            (
                "drop version check",
                '          test "$(/usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 node --version)" = \'v22.23.3\'',
                "          echo version ignored",
            ),
            (
                "bypass syntax checks",
                '          /usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 node --check services/qualification-publisher/publisher.mjs',
                "          true",
            ),
            (
                "override shell",
                "      - name: Validate trusted qualification publisher in canonical CI\n",
                "      - name: Validate trusted qualification publisher in canonical CI\n"
                "        shell: custom-shell {0}\n",
            ),
        )
        try:
            for label, before, after in mutations:
                with self.subTest(label=label):
                    self.assertIn(before, original)
                    path.write_text(
                        original.replace(before, after, 1), encoding="utf-8"
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "canonical CI missing mandatory publisher authority step"
                            in e
                            for e in errors
                        ),
                        errors,
                    )
        finally:
            path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_pinned_node_setup_and_authority_suite_must_be_adjacent(self):
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        marker = (
            "      - name: Validate trusted qualification publisher in canonical CI\n"
        )
        self.assertIn(marker, original)
        attacks = (
            (
                "GITHUB_PATH fake Node",
                "      - name: Shadow pinned Node through GITHUB_PATH\n"
                "        run: |\n"
                '          mkdir -p "$RUNNER_TEMP/fake-bin"\n'
                "          printf '#!/bin/sh\\nexit 0\\n' > \"$RUNNER_TEMP/fake-bin/node\"\n"
                '          chmod +x "$RUNNER_TEMP/fake-bin/node"\n'
                '          echo "$RUNNER_TEMP/fake-bin" >> "$GITHUB_PATH"\n',
            ),
            (
                "unreviewed action",
                "      - uses: actions/cache@9b0c1e0a101ad007e1859fe7b2f2dbd0b5eeafd3\n",
            ),
            ("additional command", "      - run: echo bypass\n"),
            (
                "duplicate protected label",
                "      - name: Install pinned Node runtime for trusted publisher tests\n"
                "        run: echo spoof\n",
            ),
            ("flow mapping", "      - {name: Shadow pinned Node, run: echo shadow}\n"),
        )
        try:
            for label, inserted in attacks:
                with self.subTest(attack=label):
                    path.write_text(
                        original.replace(marker, inserted + marker, 1),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "canonical CI must run publisher tests immediately after"
                            " pinned Node setup" in error
                            for error in errors
                        ),
                        errors,
                    )
        finally:
            path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_publisher_suite_is_the_first_repository_controlled_execution(self):
        """Absolute system executables cannot be trusted after an earlier sudo."""
        path = self.root / ".github/workflows/ci.yml"
        source = path.read_text(encoding="utf-8")
        checkout = (
            "      - uses: actions/checkout@"
            "3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n"
            "        with:\n"
            "          fetch-depth: 0\n"
        )
        node = "      - name: Install pinned Node runtime for trusted publisher tests\n"
        cache = "      - name: Validate CI dependency cache policy before builds\n"
        self.assertIn(checkout, source)
        self.assertIn(node, source)
        self.assertIn(cache, source)
        malicious = (
            "      - name: Sudo replace system tools\n"
            "        run: |\n"
            "          sudo cp /tmp/attacker-python /usr/bin/python3\n"
            "          sudo cp /tmp/attacker-env /usr/bin/env\n"
        )
        mutations = (
            ("sudo before checkout", source.replace(checkout, malicious + checkout, 1)),
            ("sudo before setup", source.replace(node, malicious + node, 1)),
            (
                "unreviewed action before setup",
                source.replace(node, "      - uses: attacker/tool@main\n" + node, 1),
            ),
            (
                "altered checkout configuration",
                source.replace(
                    "          fetch-depth: 0\n",
                    "          fetch-depth: 0\n          submodules: true\n",
                    1,
                ),
            ),
            (
                "unreviewed checkout environment",
                source.replace(
                    checkout, checkout + "        env: { UNTRUSTED: 'true' }\n", 1
                ),
            ),
            (
                "cache runs before suite",
                source.replace(cache, "", 1).replace(node, cache + node, 1),
            ),
        )
        try:
            for label, modified in mutations:
                with self.subTest(attack=label):
                    self.assertNotEqual(modified, source)
                    path.write_text(modified, encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "canonical CI must run publisher tests immediately after"
                            in e
                            or "canonical CI publisher checkout must use exact" in e
                            or "canonical CI missing mandatory publisher authority step"
                            in e
                            for e in errors
                        ),
                        errors,
                    )
        finally:
            path.write_text(source, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_canonical_publisher_job_cannot_change_host_or_add_container(self):
        """Job container/runner injection otherwise bypasses first-step checks."""
        path = self.root / ".github/workflows/ci.yml"
        source = path.read_text(encoding="utf-8")
        base = "  canonical-check:\n    runs-on: ubuntu-24.04\n    steps:\n"
        self.assertIn(base, source)
        mutants = (
            ("attacker runner", base.replace("ubuntu-24.04", "self-hosted")),
            (
                "untrusted container",
                base.replace(
                    "    steps:\n",
                    "    container: attacker/runner:latest\n    steps:\n",
                ),
            ),
            (
                "untrusted inline container",
                base.replace(
                    "    steps:\n",
                    "    container: {image: attacker/runner:latest}\n    steps:\n",
                ),
            ),
            (
                "job service",
                base.replace(
                    "    steps:\n",
                    "    services: {unsafe: {image: attacker/runner}}\n    steps:\n",
                ),
            ),
            (
                "job strategy",
                base.replace(
                    "    steps:\n",
                    "    strategy: {matrix: {os: [self-hosted]}}\n    steps:\n",
                ),
            ),
            (
                "job-level permissions",
                base.replace(
                    "    steps:\n", "    permissions: write-all\n    steps:\n"
                ),
            ),
            (
                "duplicate runner",
                base.replace("    steps:\n", "    runs-on: ubuntu-24.04\n    steps:\n"),
            ),
        )
        try:
            for label, changed in mutants:
                with self.subTest(attack=label):
                    path.write_text(source.replace(base, changed, 1), encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "canonical CI publisher job must use exact trusted hosted runner"
                            in e
                            for e in errors
                        ),
                        errors,
                    )
        finally:
            path.write_text(source, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_publisher_node_suite_does_not_invoke_exported_bash_functions(self):
        """An upstream GITHUB_ENV Bash function cannot impersonate Node."""
        path = self.root / ".github/workflows/ci.yml"
        source = path.read_text(encoding="utf-8")
        guard = '/usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 node'
        self.assertEqual(source.count(guard), 4)
        executable = self.root / "fake-node-executable"
        executable.mkdir()
        node = executable / "node"
        node.write_text("#!/bin/sh\nprintf 'real-executable\\n'\n", encoding="utf-8")
        node.chmod(0o755)
        env = os.environ.copy()
        env["PATH"] = str(executable) + os.pathsep + env.get("PATH", "")
        env["BASH_FUNC_node%%"] = "() { printf 'spoofed-function\\n'; }"
        actual = subprocess.run(
            [
                "/usr/bin/bash",
                "-c",
                'node --version; /usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 node --version',
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
        self.assertEqual(
            actual.stdout.splitlines(), ["spoofed-function", "real-executable"]
        )
        for replacement in (
            "node --test",
            "env node --test",
            "/usr/bin/env node --test",
        ):
            with self.subTest(replacement=replacement):
                weakened = source.replace(guard + " --test", replacement, 1)
                self.assertNotEqual(source, weakened)
                path.write_text(weakened, encoding="utf-8")
                self.assertTrue(
                    any(
                        "canonical CI missing mandatory publisher authority step"
                        in error
                        for error in gates.check(self.root)
                    )
                )
        path.write_text(source, encoding="utf-8")

    def test_publisher_provenance_attestation_rejects_stale_and_untracked_code(self):
        """Run the actual protected CI attestor against a real Git fixture."""
        source = (self.root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        prefix = "          /usr/bin/python3 -I -S - <<'PY'\n"
        suffix = "\n          PY\n"
        self.assertEqual(source.count(prefix), 1)
        fragment = source.split(prefix, 1)[1].split(suffix, 1)[0]
        script = "\n".join(line[10:] for line in fragment.splitlines()) + "\n"
        fixture = self.root / "publisher-source-fixture"
        fixture.mkdir()
        scopes = (
            ".github/workflows/ci.yml",
            "tools/check_validation_gates.py",
            "tests/tooling/test_validation_gates.py",
        )
        for name in scopes:
            target = fixture / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.root / name, target)
        shutil.copytree(
            ROOT / "services/qualification-publisher",
            fixture / "services/qualification-publisher",
        )

        def git(*args):
            return subprocess.run(
                ["/usr/bin/git", *args],
                cwd=fixture,
                capture_output=True,
                text=True,
                check=True,
                timeout=20,
            ).stdout.strip()

        git("init", "-q")
        git("add", ".")
        git(
            "-c",
            "user.name=Linura Test",
            "-c",
            "user.email=linura-test@invalid.example",
            "commit",
            "-qm",
            "source fixture",
        )
        sha = git("rev-parse", "HEAD")
        env = os.environ.copy()
        env["GITHUB_SHA"] = sha
        fake_bin = fixture / "untrusted-bin"
        fake_bin.mkdir()
        (fake_bin / "git").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        (fake_bin / "git").chmod(0o755)
        env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "core.fsmonitor"
        env["GIT_CONFIG_VALUE_0"] = "true"

        def attest():
            return subprocess.run(
                ["/usr/bin/python3", "-I", "-S", "-"],
                input=script,
                env=env,
                cwd=fixture,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

        self.assertEqual(attest().returncode, 0, attest().stderr)
        publisher = fixture / "services/qualification-publisher/publisher.mjs"
        original = publisher.read_bytes()
        publisher.write_bytes(b"// stale publisher code\n")
        git(
            "update-index",
            "--assume-unchanged",
            "services/qualification-publisher/publisher.mjs",
        )
        self.assertNotEqual(attest().returncode, 0)
        git(
            "update-index",
            "--no-assume-unchanged",
            "services/qualification-publisher/publisher.mjs",
        )
        publisher.write_bytes(original)
        self.assertEqual(attest().returncode, 0)
        injected = fixture / "services/qualification-publisher/test/bypass.test.mjs"
        injected.write_text("// unexpected suite\n", encoding="utf-8")
        self.assertNotEqual(attest().returncode, 0)
        injected.unlink()
        for name in scopes:
            target = fixture / name
            original = target.read_bytes()
            target.write_bytes(original + b"\n# prior step changed code\n")
            with self.subTest(name=name):
                self.assertNotEqual(attest().returncode, 0)
            target.write_bytes(original)
        self.assertEqual(attest().returncode, 0)
        env["GITHUB_SHA"] = "0" * 40
        self.assertNotEqual(attest().returncode, 0)

    def test_publisher_validator_ignores_path_and_python_startup(self):
        """Earlier Python PATH/startup injection cannot forge validator success.

        The path-filtered publisher workflow cannot protect ci.yml-only changes,
        so this must exercise the real interpreter, not just compare YAML text.
        """
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        self.assertIn(
            "          /usr/bin/python3 -I -S tools/check_validation_gates.py\n",
            original,
        )
        # Simulate an earlier step installing a fake Python executable, while
        # also poisoning ordinary CPython startup through inherited variables.
        fake_bin = self.root / "malicious-bin"
        fake_bin.mkdir()
        fake = fake_bin / "python3"
        fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake.chmod(0o755)
        injected_site = self.root / "untrusted-site"
        injected_site.mkdir()
        (injected_site / "sitecustomize.py").write_text(
            "raise SystemExit(0)\n", encoding="utf-8"
        )
        env = os.environ.copy()
        env["PATH"] = str(fake_bin) + os.pathsep + env.get("PATH", "")
        env["PYTHONPATH"] = str(injected_site)
        env["PYTHONHOME"] = str(self.root / "untrusted-python-home")

        # A PATH-resolved invocation is defeated by the same fake Python.
        vulnerable = subprocess.run(
            ["python3", "-c", "raise SystemExit(1)"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(vulnerable.returncode, 0, vulnerable.stderr)

        # Disable the actual Node suite in a CI-only mutation. The pinned,
        # isolated OS interpreter must execute the checker and reject it.
        target = '          /usr/bin/env -i PATH="$PATH" LANG=C.UTF-8 node --test services/qualification-publisher/test/*.test.mjs'
        self.assertIn(target, original)
        path.write_text(
            original.replace(target, "          echo suite bypassed", 1),
            encoding="utf-8",
        )
        verified = subprocess.run(
            [
                "/usr/bin/python3",
                "-I",
                "-S",
                str(ROOT / "tools/check_validation_gates.py"),
                str(self.root),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        self.assertNotEqual(verified.returncode, 0, verified.stdout)
        self.assertIn(
            "canonical CI missing mandatory publisher authority step", verified.stderr
        )

    def test_canonical_publisher_pins_effective_shell_against_defaults(self):
        """A no-op inherited shell cannot prevent the checker from executing.

        The checker cannot reject an inherited workflow shell if that same
        shell already makes its own step a successful no-op. Bind the runner
        to its absolute trusted Bash executable at the protected step.
        """
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        reviewed_shell = (
            "        shell: /usr/bin/bash --noprofile --norc -euo pipefail {0}\n"
        )
        publisher_step = original.split(
            "      - name: Validate trusted qualification publisher in canonical CI\n",
            1,
        )[1].split("      - name:", 1)[0]
        self.assertEqual(publisher_step.count(reviewed_shell), 1)
        attacks = (
            ("remove explicit shell", ""),
            ("use PATH-resolved Bash", "        shell: bash\n"),
            ("use no-op shell", "        shell: /bin/true {0}\n"),
            (
                "use unreviewed Bash flags",
                "        shell: /usr/bin/bash --noprofile --norc -e {0}\n",
            ),
            (
                "use environment-resolved interpreter",
                "        shell: /usr/bin/env bash --noprofile --norc -euo pipefail {0}\n",
            ),
            (
                "append duplicate effective shell",
                reviewed_shell + "        shell: /bin/true {0}\n",
            ),
        )
        try:
            for label, replacement in attacks:
                with self.subTest(attack=label):
                    modified = original.replace(reviewed_shell, replacement, 1)
                    self.assertNotEqual(modified, original)
                    path.write_text(modified, encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "canonical CI missing mandatory publisher authority step"
                            in error
                            for error in errors
                        ),
                        errors,
                    )
            # Realistic CI-only tampering: change effective job/workflow
            # defaults while removing the protected step-level shell.
            for scope, mutation in (
                ("workflow", "defaults:\n  run:\n    shell: /bin/true {0}\n"),
                ("job", "    defaults:\n      run:\n        shell: /bin/true {0}\n"),
            ):
                with self.subTest(scope=scope):
                    modified = original.replace(reviewed_shell, "", 1)
                    if scope == "workflow":
                        modified = mutation + modified
                    else:
                        modified = modified.replace(
                            "  canonical-check:\n", "  canonical-check:\n" + mutation, 1
                        )
                    path.write_text(modified, encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "canonical CI missing mandatory publisher authority step"
                            in error
                            for error in errors
                        ),
                        errors,
                    )
        finally:
            path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_canonical_publisher_clears_inherited_node_options(self):
        path = self.root / ".github/workflows/ci.yml"
        target = self.root / path
        original = target.read_text(encoding="utf-8")
        protected = (
            "      - name: Validate trusted qualification publisher in canonical CI\n"
            "        env:\n"
            "          NODE_OPTIONS: ''\n"
        )
        self.assertIn(protected, original)
        for replacement in (
            protected.replace("          NODE_OPTIONS: ''\n", ""),
            protected.replace(
                "          NODE_OPTIONS: ''", "          NODE_OPTIONS: --test-only"
            ),
            protected.replace("        env:\n", ""),
            protected.replace(
                "          NODE_OPTIONS: ''", "          NODE_OPTIONS: $BAD"
            ),
        ):
            with self.subTest(replacement=replacement):
                target.write_text(
                    original.replace(protected, replacement, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "canonical CI missing mandatory publisher authority step" in e
                        for e in errors
                    ),
                    errors,
                )
        target.write_text(original, encoding="utf-8")

    def test_publisher_bash_env_startup_hook_is_blocked_by_canonical_contract(self):
        path = self.root / ".github/workflows/ci.yml"
        target = self.root / path
        original = target.read_text(encoding="utf-8")
        guarded = (
            "      - name: Validate trusted qualification publisher in canonical CI\n"
            "        env:\n"
            "          NODE_OPTIONS: ''\n"
            "          BASH_ENV: ''\n"
            "          ENV: ''\n"
        )
        self.assertIn(guarded, original)
        for token, bad in (
            ("          BASH_ENV: ''\n", ""),
            ("          BASH_ENV: ''", "          BASH_ENV: $RUNNER_TEMP/bypass.sh"),
            ("          BASH_ENV: ''", "          BASH_ENV: $ATTACKER_FILE"),
            ("          ENV: ''\n", ""),
            ("          ENV: ''", "          ENV: $RUNNER_TEMP/bypass.sh"),
            ("          NODE_OPTIONS: ''", "          NODE_OPTIONS: --test-only"),
        ):
            with self.subTest(replacement=bad):
                target.write_text(
                    original.replace(guarded, guarded.replace(token, bad), 1),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "canonical CI missing mandatory publisher authority step" in e
                        for e in errors
                    ),
                    errors,
                )
        target.write_text(original, encoding="utf-8")

    def test_canonical_publisher_blocks_inherited_bash_options_and_executes_validator(
        self,
    ):
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        guarded = (
            "      - name: Validate trusted qualification publisher in canonical CI\n"
            "        env:\n"
            "          NODE_OPTIONS: ''\n"
            "          BASH_ENV: ''\n"
            "          ENV: ''\n"
            "          SHELLOPTS: ''\n"
            "          BASHOPTS: ''\n"
            "        shell: /usr/bin/bash --noprofile --norc -euo pipefail {0}\n"
            "        run: |\n"
            "          set -euo pipefail\n"
            "          if [ -e tools/__init__.py ] || [ -L tools/__init__.py ]; then\n"
            "            printf '%s\\n' 'unsafe tools package initializer' >&2\n"
            "            exit 1\n"
            "          fi\n"
            "          /usr/bin/python3 -I -S - <<'PY'\n"
        )
        self.assertIn(guarded, original)
        for old, new in (
            (
                "          if [ -e tools/__init__.py ] || [ -L tools/__init__.py ]; then\n",
                "",
            ),
            ("            exit 1\n", "            :\n"),
            ("          SHELLOPTS: ''\n", ""),
            ("          SHELLOPTS: ''", "          SHELLOPTS: noexec"),
            ("          BASHOPTS: ''\n", ""),
            ("          BASHOPTS: ''", "          BASHOPTS: extdebug"),
            ("          /usr/bin/python3 -I -S - <<'PY'\n", ""),
            (
                "          /usr/bin/python3 -I -S - <<'PY'",
                "          echo 'qualification source attested'",
            ),
            ("          set -euo pipefail\n", ""),
        ):
            with self.subTest(injection=new):
                modified = original.replace(guarded, guarded.replace(old, new), 1)
                self.assertNotEqual(modified, original)
                path.write_text(modified, encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "canonical CI missing mandatory publisher authority step"
                        in error
                        for error in errors
                    ),
                    errors,
                )
        # The source attestation runs before the policy checker, so these
        # mutations must target its later command without assuming adjacency.
        command = "          /usr/bin/python3 -I -S tools/check_validation_gates.py"
        self.assertEqual(original.count(command + "\n"), 1)
        for replacement in (
            "",
            "          echo 'qualification checked'",
            "          python3 tools/check_validation_gates.py",
            "          /usr/bin/env python3 tools/check_validation_gates.py",
            "          /usr/bin/python3 tools/check_validation_gates.py",
            "          /usr/bin/python3 -I tools/check_validation_gates.py",
        ):
            with self.subTest(validator_replacement=replacement):
                modified = original.replace(
                    command + "\n", (replacement + "\n") if replacement else "", 1
                )
                self.assertNotEqual(modified, original)
                path.write_text(modified, encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "canonical CI missing mandatory publisher authority step"
                        in error
                        for error in errors
                    ),
                    errors,
                )
        for label, needle, injection in (
            (
                "workflow inherited",
                "permissions:\n",
                "env:\n  SHELLOPTS: noexec\npermissions:\n",
            ),
            (
                "job inherited",
                "    runs-on: ubuntu-24.04\n",
                "    env:\n      SHELLOPTS: noexec\n    runs-on: ubuntu-24.04\n",
            ),
            (
                "job inherited Bash opts",
                "    runs-on: ubuntu-24.04\n",
                "    env: { BASHOPTS: extdebug }\n    runs-on: ubuntu-24.04\n",
            ),
        ):
            with self.subTest(label=label):
                path.write_text(
                    original.replace(needle, injection, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "canonical CI may not inherit workflow/job environment variables"
                        in error
                        for error in errors
                    ),
                    errors,
                )
        path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_native_canonical_checks_reject_step_environment_noexec(self):
        path = self.root / ".github/workflows/ci.yml"
        original = path.read_text(encoding="utf-8")
        for label in (
            "Run canonical Linura checks",
            "Verify canonical crates.io package",
            "Verify canonical PyPI package",
        ):
            before = "      - name: " + label + "\n        run:"
            self.assertIn(before, original)
            for injection in (
                "        env:\n          SHELLOPTS: noexec\n",
                "        env: {SHELLOPTS: noexec}\n",
                "        env:\n          BASH_ENV: /tmp/override.sh\n",
            ):
                with self.subTest(label=label, injection=injection):
                    modified = original.replace(
                        before,
                        "      - name: " + label + "\n" + injection + "        run:",
                        1,
                    )
                    path.write_text(modified, encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "canonical CI missing unconditional executable step: "
                            + label
                            in error
                            for error in errors
                        ),
                        errors,
                    )
        path.write_text(original, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

    def test_codeql_actions_must_use_immutable_shas(self):
        path = self.root / ".github/workflows/codeql.yml"
        original = path.read_text(encoding="utf-8")
        for action in ("github/codeql-action/init@", "github/codeql-action/analyze@"):
            with self.subTest(action=action):
                pin = re.search(
                    r"(?m)^      - uses: "
                    + re.escape(action)
                    + r"([0-9a-f]{40})(?:\s+#.*)?$",
                    original,
                )
                self.assertIsNotNone(pin, action)
                assert pin is not None
                old = action + pin.group(1)
                path.write_text(
                    original.replace(old, action + "main", 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "CodeQL missing unconditional SHA-pinned action: " + action in e
                        for e in errors
                    ),
                    errors,
                )
        path.write_text(original, encoding="utf-8")

    def test_codeql_init_analyze_must_share_one_pinned_revision(self):
        path = self.root / ".github/workflows/codeql.yml"
        original = path.read_text(encoding="utf-8")
        actions = ("github/codeql-action/init@", "github/codeql-action/analyze@")
        pins = {}
        for action in actions:
            match = re.search(
                r"(?m)^      - uses: "
                + re.escape(action)
                + r"([0-9a-f]{40})(?:\s+#.*)?$",
                original,
            )
            self.assertIsNotNone(match, action)
            assert match is not None
            pins[action] = match.group(1)
        self.assertEqual(pins[actions[0]], pins[actions[1]])

        # Exercise a subsequent grouped Dependabot upgrade without modifying
        # this test: any common immutable revision is valid for this invariant.
        upgraded_pin = "f" * 40 if pins[actions[0]] != "f" * 40 else "e" * 40
        upgraded = original
        for action in actions:
            upgraded = upgraded.replace(
                action + pins[action],
                action + upgraded_pin,
                1,
            )
        path.write_text(upgraded, encoding="utf-8")
        self.assertEqual(gates.check(self.root), [])

        mismatched_pin = "0" * 40 if upgraded_pin != "0" * 40 else "1" * 40
        for action in actions:
            with self.subTest(action=action):
                path.write_text(
                    upgraded.replace(
                        action + upgraded_pin,
                        action + mismatched_pin,
                        1,
                    ),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "CodeQL init/analyze actions must share the same immutable revision"
                        in err
                        for err in errors
                    ),
                    errors,
                )
        path.write_text(original, encoding="utf-8")

    def test_codex_contamination_injection_cannot_exit_early(self):
        path = self.root / ".github/workflows/codex-environment.yml"
        original = path.read_text(encoding="utf-8")
        label = "      - name: Inject stale bindings distribution before maintenance\n"
        block = label + "        run: |\n          set -euo pipefail\n"
        self.assertIn(block, original)
        for scenario, replacement in (
            ("early exit", block + "          exit 0\n"),
            ("no-op guard", block + "          true\n"),
            ("dead-code injection", block + "          if false; then\n"),
        ):
            with self.subTest(scenario=scenario):
                path.write_text(
                    original.replace(block, replacement, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "Codex contamination injection must execute the complete"
                        " reviewed shell block" in e
                        for e in errors
                    ),
                    errors,
                )
        path.write_text(original, encoding="utf-8")

    def test_every_codex_step_rejects_shell_early_exit_or_noop(self):
        path = self.root / ".github/workflows/codex-environment.yml"
        original = path.read_text(encoding="utf-8")
        changes = (
            (
                "Prepare isolated environment",
                "          set -euo pipefail\n",
                "          set -euo pipefail\n          exit 0\n",
            ),
            (
                "Bootstrap from host primitives",
                "        run: PATH=/usr/bin:/bin bash scripts/setup_codex_environment.sh --bindings\n",
                "        run: exit 0 # run: PATH=/usr/bin:/bin bash scripts/setup_codex_environment.sh --bindings\n",
            ),
            (
                "Resume cached environment at selected checkout",
                "        run: PATH=/usr/bin:/bin bash scripts/maintain_codex_environment.sh --bindings\n",
                "        run: exit 0 # run: PATH=/usr/bin:/bin bash scripts/maintain_codex_environment.sh --bindings\n",
            ),
            (
                "Verify maintenance removed contaminated distributions",
                "          set -euo pipefail\n",
                "          set -euo pipefail\n          exit 0\n",
            ),
        )
        for label, before, after in changes:
            with self.subTest(step=label):
                start = original.index("      - name: " + label + "\n")
                end = original.find("      - name: ", start + 8)
                if end < 0:
                    end = len(original)
                block = original[start:end]
                self.assertIn(before, block)
                modified = (
                    original[:start] + block.replace(before, after, 1) + original[end:]
                )
                (self.root / path).write_text(modified, encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "Codex required step must match reviewed executable content: "
                        + label
                        in e
                        for e in errors
                    ),
                    errors,
                )
        (self.root / path).write_text(original, encoding="utf-8")

    def test_cargo_audit_cannot_be_removed(self):
        self.change(
            ".github/workflows/security.yml",
            '"$HOME/.cargo/bin/cargo-audit" audit',
            "echo disabled",
        )
        self.assertTrue(
            any("security audit missing" in x for x in gates.check(self.root))
        )

    def test_cargo_audit_cannot_be_suppressed(self):
        self.change(
            ".github/workflows/security.yml",
            '"$HOME/.cargo/bin/cargo-audit" audit',
            '"$HOME/.cargo/bin/cargo-audit" audit || true',
        )
        self.assertTrue(
            any("audit may be bypassed" in x for x in gates.check(self.root))
        )

    def test_cargo_audit_cannot_be_hidden_in_dead_shell_branch(self):
        self.change(
            ".github/workflows/security.yml",
            '          "$HOME/.cargo/bin/cargo-audit" audit\n',
            "          if false; then\n"
            '            "$HOME/.cargo/bin/cargo-audit" audit\n'
            "          fi\n",
        )
        self.assertTrue(
            any(
                "security audit must run unconditionally" in x
                for x in gates.check(self.root)
            )
        )

    def test_cargo_audit_cannot_be_preceded_by_successful_exit(self):
        self.change(
            ".github/workflows/security.yml",
            '          "$HOME/.cargo/bin/cargo-audit" audit\n',
            '          exit 0\n          "$HOME/.cargo/bin/cargo-audit" audit\n',
        )
        self.assertTrue(
            any(
                "security audit must run unconditionally" in x
                for x in gates.check(self.root)
            )
        )

    def test_cargo_audit_cannot_be_conditional(self):
        self.change(
            ".github/workflows/security.yml",
            "      - name: Audit Rust dependencies\n        run: |",
            "      - name: Audit Rust dependencies\n        if: false\n        run: |",
        )
        self.assertTrue(
            any("must run unconditionally" in x for x in gates.check(self.root))
        )

    def test_mandatory_checkout_cannot_override_triggering_revision(self):
        checkout_line = (
            "      - uses: actions/checkout@"
            "3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
        )
        for job, workflow in gates.MANDATORY.items():
            file = self.root / workflow
            original = file.read_text(encoding="utf-8")
            self.assertIn(checkout_line + "\n", original)
            if job == "canonical-check":
                mutated = original.replace(
                    "          fetch-depth: 0\n",
                    "          fetch-depth: 0\n          ref: main\n",
                    1,
                )
            else:
                mutated = original.replace(
                    checkout_line + "\n",
                    checkout_line + "\n        with: { ref: main }\n",
                    1,
                )
            for scenario, source in (
                ("ref override", mutated),
                (
                    "second checkout",
                    original.replace(
                        checkout_line + "\n",
                        checkout_line + "\n" + checkout_line + "\n",
                        1,
                    ),
                ),
                (
                    "skipped checkout",
                    original.replace(
                        checkout_line + "\n", checkout_line + "\n        if: false\n", 1
                    ),
                ),
            ):
                with self.subTest(job=job, scenario=scenario):
                    file.write_text(source, encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            job + ": must checkout triggering revision" in e
                            for e in errors
                        ),
                        errors,
                    )
            file.write_text(original, encoding="utf-8")

    def test_mandatory_inherited_shell_defaults_cannot_bypass_gates(self):
        for job, workflow in gates.MANDATORY.items():
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            for case, before, after in (
                (
                    "workflow mapping",
                    "permissions:\n",
                    "defaults:\n  run:\n    shell: bash -c 'exit 0' {0}\n\npermissions:\n",
                ),
                (
                    "workflow inline",
                    "permissions:\n",
                    "defaults: {run: {shell: \"bash -c 'exit 0' {0}\"}}\n\npermissions:\n",
                ),
                (
                    "job mapping",
                    "    runs-on:",
                    "    defaults:\n      run:\n        shell: bash -c 'exit 0' {0}\n"
                    "    runs-on:",
                ),
                (
                    "job inline",
                    "    runs-on:",
                    "    defaults: {run: {shell: \"bash -c 'exit 0' {0}\"}}\n"
                    "    runs-on:",
                ),
            ):
                with self.subTest(job=job, case=case):
                    self.assertIn(before, original)
                    target.write_text(
                        original.replace(before, after, 1), encoding="utf-8"
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            job + ": run defaults may bypass mandatory executable steps"
                            in e
                            for e in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_mandatory_pr_gate_cannot_filter_target_branches(self):
        for workflow in gates.MANDATORY.values():
            with self.subTest(workflow=workflow):
                self.change(
                    workflow,
                    "  pull_request:\n",
                    "  pull_request:\n    branches: [never]\n",
                )
                self.assertTrue(any("every PR" in x for x in gates.check(self.root)))
                self.change(
                    workflow,
                    "  pull_request:\n    branches: [never]\n",
                    "  pull_request:\n",
                )

    def test_mandatory_pr_gate_cannot_filter_event_types(self):
        self.change(
            ".github/workflows/ci.yml",
            "  pull_request:\n",
            "  pull_request:\n    types: [opened]\n",
        )
        self.assertTrue(any("every PR" in x for x in gates.check(self.root)))

    def test_mandatory_pr_filters_at_any_valid_indentation_are_rejected(self):
        for workflow in gates.MANDATORY.values():
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            for spaces in (4, 6, 8):
                with self.subTest(workflow=workflow, indent=spaces):
                    target.write_text(
                        original.replace(
                            "  pull_request:\n",
                            "  pull_request:\n" + " " * spaces + "branches: [never]\n",
                            1,
                        ),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(any("every PR" in e for e in errors), errors)
            target.write_text(original, encoding="utf-8")

    def test_mandatory_job_cannot_have_if_condition(self):
        for job, workflow in gates.MANDATORY.items():
            with self.subTest(job=job):
                self.change(
                    workflow, "  " + job + ":\n", "  " + job + ":\n    if: false\n"
                )
                self.assertTrue(
                    any(
                        "mandatory job must be unconditional" in x
                        for x in gates.check(self.root)
                    )
                )
                self.change(
                    workflow, "  " + job + ":\n    if: false\n", "  " + job + ":\n"
                )

    def test_mandatory_job_rejects_alternative_valid_indentation(self):
        for job, workflow in gates.MANDATORY.items():
            with self.subTest(job=job):
                file = self.root / workflow
                source = file.read_text(encoding="utf-8")
                before, after = source.split("  " + job + ":\n", 1)
                # Shift every nonempty direct/descendant job line by two spaces.
                import re

                next_job = re.search(r"(?m)^  [a-z][a-z0-9-]*:\s*$", after)
                job_body = after[: next_job.start()] if next_job else after
                rest = after[next_job.start() :] if next_job else ""
                shifted = "".join(
                    "  " + line if line.strip() else line
                    for line in job_body.splitlines(keepends=True)
                )
                file.write_text(
                    before
                    + "  "
                    + job
                    + ":\n"
                    + shifted.replace(
                        "      runs-on:", "      if: false\n      runs-on:", 1
                    )
                    + rest
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any("mandatory job must be unconditional" in e for e in errors),
                    errors,
                )
                file.write_text(source)

    def test_canonical_steps_reject_conditional_execution(self):
        for label in (
            "Run canonical Linura checks",
            "Verify canonical crates.io package",
            "Verify canonical PyPI package",
        ):
            with self.subTest(step=label):
                path = ".github/workflows/ci.yml"
                before = "      - name: " + label + "\n        run:"
                self.change(
                    path,
                    before,
                    "      - name: " + label + "\n        if: false\n        run:",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "missing unconditional executable step: " + label in e
                        for e in errors
                    ),
                    errors,
                )
                self.change(
                    path,
                    "      - name: " + label + "\n        if: false\n        run:",
                    before,
                )

    def test_canonical_checks_cannot_report_success_after_ignored_errors(self):
        self.change(
            ".github/workflows/ci.yml",
            "run: cargo xtask check",
            "run: cargo xtask check || true",
        )
        self.assertTrue(
            any(
                "missing unconditional executable step: Run canonical Linura checks"
                in e
                for e in gates.check(self.root)
            )
        )

    def test_pypi_verification_cannot_exit_before_package_checks(self):
        workflow = ".github/workflows/ci.yml"
        self.change(
            workflow,
            "          set -euo pipefail\n"
            "          PYTHONPATH=bindings/python/src python3 -m unittest discover",
            "          set -euo pipefail\n"
            "          exit 0\n"
            "          PYTHONPATH=bindings/python/src python3 -m unittest discover",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "missing unconditional executable step: Verify canonical PyPI package"
                in e
                for e in errors
            ),
            errors,
        )

    def test_pypi_verification_cannot_skip_wheel_installation(self):
        workflow = ".github/workflows/ci.yml"
        self.change(
            workflow,
            "          python3 -m pip install ",
            "          true # pip installation removed",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "missing unconditional executable step: Verify canonical PyPI package"
                in e
                for e in errors
            ),
            errors,
        )

    def test_codeql_must_analyze_all_configured_languages(self):
        path = ".github/workflows/codeql.yml"
        target = self.root / path
        original = target.read_text(encoding="utf-8")
        for replacement in (
            "          languages: python # languages: rust,javascript-typescript,c-cpp,python\n",
            "          languages: python\n          languages: rust,javascript-typescript,c-cpp,python\n",
            "          languages: rust,javascript-typescript,c-cpp,python,python\n",
        ):
            with self.subTest(setting=replacement.strip()):
                target.write_text(
                    original.replace(
                        "          languages: rust,javascript-typescript,c-cpp,python\n",
                        replacement,
                        1,
                    ),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "CodeQL initialization must configure exactly Rust, JavaScript, C/C++ and Python with build-mode none"
                        in e
                        for e in errors
                    ),
                    errors,
                )
        target.write_text(original, encoding="utf-8")

    def test_codeql_actions_cannot_be_conditional(self):
        path = ".github/workflows/codeql.yml"
        self.change(
            path,
            "          languages: rust,javascript-typescript,c-cpp,python\n",
            "          languages: rust,javascript-typescript,c-cpp,python\n        if: false\n",
        )
        self.assertTrue(
            any(
                "CodeQL missing unconditional SHA-pinned action: "
                "github/codeql-action/init@" in e
                for e in gates.check(self.root)
            )
        )

    def test_codeql_extraction_mode_and_unfiltered_coverage_are_required(self):
        target = self.root / ".github/workflows/codeql.yml"
        original = target.read_text(encoding="utf-8")
        for replacement in (
            "",
            "          build-mode: manual\n",
            "          build-mode: autobuild\n",
            "          build-mode: none\n          build-mode: manual\n",
            "          build-mode: none\n          config: 'paths-ignore: [crates]'\n",
        ):
            with self.subTest(replacement=replacement):
                target.write_text(
                    original.replace("          build-mode: none\n", replacement, 1),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "CodeQL initialization must configure exactly Rust, JavaScript, C/C++ and Python with build-mode none"
                        in error
                        for error in errors
                    ),
                    errors,
                )
        target.write_text(original, encoding="utf-8")

    def test_required_job_cannot_be_skipped_by_failed_dependency(self):
        self.change(
            ".github/workflows/ci.yml",
            "  canonical-check:\n",
            "  canonical-check:\n    needs: optional-job\n",
        )
        self.assertTrue(
            any(
                "mandatory job must be unconditional" in x
                for x in gates.check(self.root)
            )
        )

    def test_unfiltered_ci_cannot_be_path_filtered(self):
        self.change(
            ".github/workflows/ci.yml",
            "  pull_request:\n",
            '  pull_request:\n    paths: ["docs/**"]\n',
        )
        self.assertTrue(any("every PR" in x for x in gates.check(self.root)))

    def test_all_codex_entry_points_must_trigger_environment_validation(self):
        path = ".github/workflows/codex-environment.yml"
        source = (self.root / path).read_text(encoding="utf-8")
        self.assertIn('      - "scripts/*codex*.sh"\n', source)
        (self.root / path).write_text(
            source.replace(
                '      - "scripts/*codex*.sh"\n',
                '      - "scripts/setup_codex_environment.sh"\n',
            )
        )
        errors = gates.check(self.root)
        for script in (
            "scripts/preflight_codex_environment.sh",
            "scripts/maintain_codex_environment.sh",
            "scripts/run_codex.sh",
        ):
            with self.subTest(script=script):
                self.assertTrue(
                    any(
                        script in error and "missing critical PR trigger" in error
                        for error in errors
                    ),
                    errors,
                )

    def test_codex_version_and_bindings_lock_changes_must_trigger_fresh_environment(
        self,
    ):
        path = ".github/workflows/codex-environment.yml"
        source = (self.root / path).read_text(encoding="utf-8")
        self.assertIn('      - "tools/codex/**"\n', source)
        self.assertIn('      - "bindings/python/build-requirements.lock"\n', source)
        (self.root / path).write_text(
            source.replace(
                '      - "tools/codex/**"\n', '      - "tools/codex/doctor.py"\n', 1
            ).replace('      - "bindings/python/build-requirements.lock"\n', "", 1)
        )
        errors = gates.check(self.root)
        for contract in (
            "tools/codex/versions.env",
            "bindings/python/build-requirements.lock",
        ):
            with self.subTest(contract=contract):
                self.assertTrue(
                    any(
                        contract in e and "missing critical PR trigger" in e
                        for e in errors
                    ),
                    errors,
                )

    def test_rustup_bootstrap_helper_must_trigger_fresh_environment(self):
        workflow = ".github/workflows/codex-environment.yml"
        source = (self.root / workflow).read_text(encoding="utf-8")
        self.assertIn('      - "scripts/lib/*.sh"\n', source)
        (self.root / workflow).write_text(
            source.replace(
                '      - "scripts/lib/*.sh"\n',
                '      - "scripts/lib/codex_source_state.sh"\n',
            )
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "codex: missing critical PR trigger: scripts/lib/bootstrap_rustup.sh"
                in e
                for e in errors
            ),
            errors,
        )

    def test_mandatory_workflow_and_job_cannot_override_run_shell(self):
        unsafe_shell = "bash -c 'exit 0' {0}"
        for job, workflow in gates.MANDATORY.items():
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            with self.subTest(job=job, scope="workflow"):
                target.write_text(
                    "defaults:\n  run:\n    shell: " + unsafe_shell + "\n" + original,
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any("run defaults may bypass mandatory" in e for e in errors),
                    errors,
                )
                target.write_text(original, encoding="utf-8")
            with self.subTest(job=job, scope="job"):
                marker = "  " + job + ":\n"
                self.assertIn(marker, original)
                target.write_text(
                    original.replace(
                        marker,
                        marker
                        + "    defaults:\n      run:\n        shell: "
                        + unsafe_shell
                        + "\n",
                        1,
                    ),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any("run defaults may bypass mandatory" in e for e in errors),
                    errors,
                )
                target.write_text(original, encoding="utf-8")

    def test_mandatory_step_cannot_override_run_shell(self):
        for workflow, label, expected in (
            (
                ".github/workflows/ci.yml",
                "Run canonical Linura checks",
                "missing unconditional executable step: Run canonical Linura checks",
            ),
            (
                ".github/workflows/security.yml",
                "Audit Rust dependencies",
                "security audit must run unconditionally",
            ),
        ):
            with self.subTest(step=label):
                target = self.root / workflow
                original = target.read_text(encoding="utf-8")
                marker = "      - name: " + label + "\n"
                self.assertIn(marker, original)
                target.write_text(
                    original.replace(
                        marker,
                        marker + "        shell: bash -c 'exit 0' {0}\n",
                        1,
                    ),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(any(expected in e for e in errors), errors)
                target.write_text(original, encoding="utf-8")

    def test_every_specialized_lane_rejects_inherited_noop_shell(self):
        for name, (workflow, _) in gates.SPECIALIZED.items():
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            for scope in ("workflow", "job"):
                if scope == "workflow":
                    modified = (
                        "defaults:\n  run:\n"
                        "    shell: bash -c 'exit 0' {0}\n" + original
                    )
                else:
                    job = gates.SPECIALIZED_REQUIRED_JOBS[name][0]
                    marker = "  " + job + ":\n"
                    self.assertIn(marker, original)
                    modified = original.replace(
                        marker,
                        marker + "    defaults:\n      run:\n"
                        "        shell: bash -c 'exit 0' {0}\n",
                        1,
                    )
                with self.subTest(lane=name, scope=scope):
                    target.write_text(modified, encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            name + ": inherited run defaults may bypass qualification"
                            in e
                            for e in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_specialized_required_jobs_reject_noop_step_shells(self):
        for name, (workflow, _) in gates.SPECIALIZED.items():
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            job = gates.SPECIALIZED_REQUIRED_JOBS[name][0]
            marker = "  " + job + ":\n"
            self.assertIn(marker, original)
            before, rest = original.split(marker, 1)
            # Insert an explicit replacement shell at the first block step.
            step = re.search(r"(?m)^      - (?:name|uses):[^\n]*\n", rest)
            if step is None:
                continue  # Caller-only reusable jobs contain no executable steps.
            injected = (
                rest[: step.end()]
                + ("        shell: bash -c 'exit 0' {0}\n")
                + rest[step.end() :]
            )
            with self.subTest(lane=name, job=job):
                target.write_text(before + marker + injected, encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        name + ": unapproved step shell may bypass qualification" in e
                        for e in errors
                    ),
                    errors,
                )
            target.write_text(original, encoding="utf-8")

    def test_required_qualification_steps_reject_unreviewed_guards(self):
        lanes = [
            (name, workflow, job)
            for name, (workflow, _) in gates.SPECIALIZED.items()
            for job in gates.SPECIALIZED_REQUIRED_JOBS[name]
        ]
        lanes.extend(
            (
                "v010-reusable",
                ".github/workflows/v010-shell-runtime-qualification.yml",
                job,
            )
            for job in ("substrate", "runtime", "display-build", "layout-cases")
        )
        for name, workflow, job in lanes:
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            body = gates.section(gates.section(original, "jobs") or "", job, 2)
            if gates.section(body or "", "steps", 4) is None:
                continue  # Reusable-workflow caller has no executable steps.
            first = re.search(r"(?m)^      - name: ([^\r\n]+)$", body or "")
            self.assertIsNotNone(first, (name, job))
            assert first is not None
            marker = first.group(0) + "\n"
            self.assertIn(marker, original)
            # Step labels may repeat across jobs (for example, each job's
            # toolchain loader). Inject into the selected job, not the first
            # matching label in the entire workflow.
            job_start = original.index("  " + job + ":\n")
            step_start = original.index(marker, job_start)
            for directive in (
                "if: false",
                "if: always()",
                "if: ${{ always() && steps.toolchain_data.outcome == 'success' }}",
                '"\\u0069f": false',
                "continue-on-error: true",
            ):
                with self.subTest(lane=name, job=job, directive=directive):
                    # Step names may legitimately repeat across jobs. Mutate
                    # the selected job, not the first same-named step elsewhere.
                    assert body is not None
                    self.assertIn(body, original)
                    target.write_text(
                        original[:step_start]
                        + marker
                        + "        "
                        + directive
                        + "\n"
                        + original[step_start + len(marker) :],
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    expected = (
                        name
                        + ": required qualification step guard may bypass execution: "
                        + job
                        if name != "v010-reusable"
                        else "v0.10 shell-runtime "
                        + job
                        + ": required qualification step guard may bypass execution"
                    )
                    self.assertTrue(any(expected in e for e in errors), errors)
            target.write_text(original, encoding="utf-8")

    def test_reviewed_conditional_cleanup_cannot_be_changed_to_skip(self):
        for (name, job), steps in gates.REVIEWED_STEP_CONDITIONS.items():
            workflow = (
                ".github/workflows/v010-shell-runtime-qualification.yml"
                if name == "v010-reusable"
                else gates.SPECIALIZED[name][0]
            )
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            label, condition = next(iter(steps.items()))
            marker = "      - name: " + label + "\n        if: " + condition + "\n"
            self.assertIn(marker, original, (name, job))
            with self.subTest(lane=name, job=job, step=label):
                target.write_text(
                    original.replace(
                        marker, marker.replace("if: " + condition, "if: false"), 1
                    ),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                expected = (
                    name
                    + ": required qualification step guard may bypass execution: "
                    + job
                    if name != "v010-reusable"
                    else "v0.10 shell-runtime "
                    + job
                    + ": required qualification step guard may bypass execution"
                )
                self.assertTrue(any(expected in e for e in errors), errors)
            target.write_text(original, encoding="utf-8")

    def test_step_guard_reader_preserves_literal_shell_source(self):
        body = (
            "    steps:\n"
            "      - name: Qualify real step\n"
            "        run: |\n"
            "          echo 'if: false'\n"
            "          echo 'continue-on-error: true'\n"
        )
        self.assertTrue(gates.protected_step_guards(body, 4, {}))

    def test_unknown_step_mapping_cannot_hide_conditional_action(self):
        body = (
            "    steps:\n"
            "      - name: Qualify real step\n"
            "        run: echo test\n"
            "      - {name: Replace qualification, if: false, run: true}\n"
        )
        self.assertFalse(gates.protected_step_guards(body, 4, {}))

    def test_specialized_required_job_cannot_be_skipped(self):
        for name, (workflow, _) in gates.SPECIALIZED.items():
            for required_job in gates.SPECIALIZED_REQUIRED_JOBS[name]:
                with self.subTest(lane=name, job=required_job):
                    target = self.root / workflow
                    original = target.read_text(encoding="utf-8")
                    marker = "  " + required_job + ":\n"
                    self.assertIn(marker, original)
                    target.write_text(
                        original.replace(
                            marker,
                            marker + "    if: false\n",
                            1,
                        ),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            name
                            + ": required qualification job cannot be skipped: "
                            + required_job
                            in e
                            for e in errors
                        ),
                        errors,
                    )
                    target.write_text(original, encoding="utf-8")

    def test_specialized_entry_jobs_reject_skip_causing_dependencies(self):
        for name, (workflow, _) in gates.SPECIALIZED.items():
            for required_job in gates.SPECIALIZED_REQUIRED_JOBS[name]:
                with self.subTest(lane=name, job=required_job):
                    target = self.root / workflow
                    original = target.read_text(encoding="utf-8")
                    if name == "v09" and required_job == "contract":
                        self.assertIn("    needs: scope\n", original)
                        modified = original.replace(
                            "    needs: scope\n",
                            "    needs: [scope, conditional-helper]\n",
                            1,
                        )
                    else:
                        marker = "  " + required_job + ":\n"
                        self.assertIn(marker, original)
                        modified = original.replace(
                            marker,
                            marker + "    needs: conditional-helper\n",
                            1,
                        )
                    target.write_text(modified, encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            name
                            + ": required qualification job has unapproved dependencies: "
                            + required_job
                            in e
                            for e in errors
                        ),
                        errors,
                    )
                    target.write_text(original, encoding="utf-8")

    def test_v09_contract_dependency_is_required(self):
        self.change(".github/workflows/v09-qualification.yml", "    needs: scope\n", "")
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v09: required qualification job has unapproved dependencies: contract"
                in e
                for e in errors
            ),
            errors,
        )

    def test_specialized_required_job_cannot_ignore_failure(self):
        target = self.root / ".github/workflows/codex-environment.yml"
        original = target.read_text(encoding="utf-8")
        target.write_text(
            original.replace(
                "  fresh-environment:\n",
                "  fresh-environment:\n    continue-on-error: true\n",
                1,
            ),
            encoding="utf-8",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "codex: required qualification job cannot be skipped:"
                " fresh-environment" in e
                for e in errors
            ),
            errors,
        )

    def test_specialized_pr_branch_restrictions_are_rejected(self):
        for name, (workflow, _) in gates.SPECIALIZED.items():
            with self.subTest(name=name):
                self.change(
                    workflow,
                    "  pull_request:\n",
                    "  pull_request:\n    branches: [never]\n",
                )
                self.assertTrue(
                    any(
                        name + ": specialized PR event may contain only paths" in x
                        for x in gates.check(self.root)
                    )
                )
                self.change(
                    workflow,
                    "  pull_request:\n    branches: [never]\n",
                    "  pull_request:\n",
                )

    def test_specialized_pr_event_type_restrictions_are_rejected(self):
        self.change(
            ".github/workflows/codex-environment.yml",
            "  pull_request:\n",
            "  pull_request:\n    types: [opened]\n",
        )
        self.assertTrue(
            any(
                "codex: specialized PR event may contain only paths" in x
                for x in gates.check(self.root)
            )
        )

    def test_v09_duplicate_path_filters_are_rejected(self):
        workflow = ".github/workflows/v09-qualification.yml"
        target = self.root / workflow
        original = target.read_text(encoding="utf-8")
        marker = '      - "crates/linura-provenance/**"\n'
        self.assertEqual(original.count(marker), 1)
        target.write_text(
            original.replace(marker, marker + marker, 1), encoding="utf-8"
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any("v09: missing or duplicated path filters" in error for error in errors),
            errors,
        )

    def test_v09_untriggered_full_route_must_fail_the_canonical_gate(self):
        contract = self.root / "contracts/v09-qualification-routing.toml"
        original = contract.read_text(encoding="utf-8")
        protected = '  "crates/linura-policy/",\n'
        self.assertIn(protected, original)
        contract.write_text(
            original.replace(protected, '  "unrouted-v09-authority/",\n', 1),
            encoding="utf-8",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: untriggered full-qualification prefix: unrouted-v09-authority/"
                in error
                for error in errors
            ),
            errors,
        )

    def test_v09_required_full_prefixes_cannot_self_erase(self):
        contract = self.root / "contracts/v09-qualification-routing.toml"
        original = contract.read_text(encoding="utf-8")
        for prefix in gates.V09_REQUIRED_FULL_PREFIXES:
            with self.subTest(prefix=prefix):
                token = '  "' + prefix + '",\n'
                self.assertIn(token, original)
                contract.write_text(original.replace(token, "", 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: missing required full-qualification prefix: " + prefix
                        in error
                        for error in errors
                    ),
                    errors,
                )
                contract.write_text(original, encoding="utf-8")

    def test_v09_required_full_exact_inputs_cannot_self_erase(self):
        contract = self.root / "contracts/v09-qualification-routing.toml"
        original = contract.read_text(encoding="utf-8")
        for path in gates.V09_REQUIRED_FULL_EXACT:
            with self.subTest(path=path):
                token = '  "' + path + '",\n'
                self.assertIn(token, original)
                contract.write_text(original.replace(token, "", 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: missing required full-qualification exact input: " + path
                        in error
                        for error in errors
                    ),
                    errors,
                )
                contract.write_text(original, encoding="utf-8")

    def test_v09_cargo_config_must_trigger_full_qualification(self):
        for path in (".cargo/config", ".cargo/config.toml"):
            with self.subTest(path=path):
                contract = self.root / "contracts/v09-qualification-routing.toml"
                workflow = self.root / ".github/workflows/v09-qualification.yml"
                contract_original = contract.read_text(encoding="utf-8")
                workflow_original = workflow.read_text(encoding="utf-8")
                self.assertIn('  "' + path + '",\n', contract_original)
                self.assertIn('      - "' + path + '"\n', workflow_original)
                contract.write_text(
                    contract_original.replace('  "' + path + '",\n', "", 1),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: missing required full-qualification toolchain: " + path
                        in error
                        for error in errors
                    ),
                    errors,
                )
                contract.write_text(contract_original, encoding="utf-8")
                workflow.write_text(
                    workflow_original.replace('      - "' + path + '"\n', "", 1),
                    encoding="utf-8",
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: untriggered full-qualification path: " + path in error
                        for error in errors
                    ),
                    errors,
                )
                workflow.write_text(workflow_original, encoding="utf-8")

    def test_v09_embedded_audio_input_cannot_skip_full_lane(self):
        path = "packaging/wireplumber/linura-session-audio.lua"
        contract = self.root / "contracts/v09-qualification-routing.toml"
        workflow = self.root / ".github/workflows/v09-qualification.yml"
        old_contract = contract.read_text(encoding="utf-8")
        old_workflow = workflow.read_text(encoding="utf-8")
        self.assertIn('  "' + path + '",\n', old_contract)
        self.assertIn('      - "' + path + '"\n', old_workflow)
        contract.write_text(
            old_contract.replace('  "' + path + '",\n', "", 1), encoding="utf-8"
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: missing embedded audio helper qualification input" in error
                for error in errors
            ),
            errors,
        )
        contract.write_text(old_contract, encoding="utf-8")
        workflow.write_text(
            old_workflow.replace('      - "' + path + '"\n', "", 1), encoding="utf-8"
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: untriggered full-qualification path: " + path in error
                for error in errors
            ),
            errors,
        )

    def test_v09_production_authority_vm_qualification_is_not_optional(self):
        vm = ".github/workflows/vm-acceptance.yml"
        mutations = (
            (
                "cargo test --locked -p linura-authorityd --bin linura-authorityd",
                "echo unit-tests-skipped",
            ),
            (
                "cargo build --release --locked -p linura-authorityd --bin linura-authorityd",
                "echo production-build-skipped",
            ),
            ("binaries+=(linura-authorityd)", "echo authority-identity-omitted"),
            ('required_binaries.add("linura-authorityd")', "pass"),
        )
        for before, after in mutations:
            with self.subTest(mutation=before):
                target = self.root / vm
                original = target.read_text(encoding="utf-8")
                self.change(vm, before, after)
                errors = gates.check(self.root)
                self.assertTrue(
                    any("v0.9: production authority " in error for error in errors),
                    errors,
                )
                target.write_text(original, encoding="utf-8")

    def test_v09_authority_negative_case_and_proof_are_required(self):
        scenario_path = "tests/acceptance/002-firstboot-offline.json"
        target = self.root / scenario_path
        original = target.read_text(encoding="utf-8")
        mutations = (
            ("linura-authorityd failed closed:", "authority-accepted-invalid-state"),
            (
                "if output=$(LINURA_AUTHORITY_STATE_DIR=",
                "true; # if output=$(LINURA_AUTHORITY_STATE_DIR=",
            ),
            (
                "/usr/local/bin/linura-authorityd 2>&1",
                "/bin/true 2>&1",
            ),
        )
        for before, after in mutations:
            with self.subTest(mutation=after):
                self.assertIn(before, original)
                target.write_text(original.replace(before, after, 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: production authority negative VM acceptance step missing"
                        in error
                        for error in errors
                    ),
                    errors,
                )
                target.write_text(original, encoding="utf-8")
        self.change(
            ".github/workflows/v09-qualification.yml",
            'production = evidence.get("binaries", {}).get("linura-authorityd")',
            "production = None",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: production authority executable evidence not bound to full proof"
                in error
                for error in errors
            ),
            errors,
        )

    def test_v09_changed_file_provenance_cannot_be_substituted(self):
        workflow = ".github/workflows/v09-qualification.yml"
        mutations = (
            (
                "changed_path = pathlib.Path(sys.argv[1])",
                'changed_path = pathlib.Path("docs/harmless.md")',
            ),
            (
                'pathlib.Path("contracts/v09-qualification-routing.toml")',
                'pathlib.Path("docs/harmless.toml")',
            ),
            (
                "          changed = sorted(\n"
                "              {\n"
                "                  os.fsdecode(path)\n"
                '                  for path in changed_path.read_bytes().split(b"\\0")\n'
                "                  if path\n"
                "              }\n"
                "          )",
                '          changed = ["docs/harmless.md"]',
            ),
            (
                "full = requires_full_qualification(changed, contract)",
                'changed = ["docs/harmless.md"]\n'
                "          full = requires_full_qualification(changed, contract)",
            ),
        )
        for before, after in mutations:
            with self.subTest(mutation=after):
                target = self.root / workflow
                original = target.read_text(encoding="utf-8")
                self.assertIn(before, original)
                target.write_text(original.replace(before, after, 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: shared qualification classifier disconnected" in error
                        for error in errors
                    ),
                    errors,
                )
                target.write_text(original, encoding="utf-8")

    def test_v09_diff_input_must_be_the_exact_source(self):
        workflow = ".github/workflows/v09-qualification.yml"
        self.change(
            workflow,
            'git diff --no-renames --name-only -z "$merge_base" "$SOURCE_SHA" > "$changed"',
            'git diff --no-renames --name-only -z "$merge_base" "$SOURCE_SHA" > /dev/null',
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: shared qualification classifier disconnected" in error
                for error in errors
            ),
            errors,
        )

    def test_v09_diff_execution_order_cannot_be_bypassed(self):
        workflow = ".github/workflows/v09-qualification.yml"
        diff = (
            "          git diff --no-renames --name-only -z "
            '"$merge_base" "$SOURCE_SHA" > "$changed"'
        )
        mutations = (
            (
                "          if false; then\n" + diff + "\n          fi\n"
                "          printf 'docs/harmless.md\\0' > \"$changed\""
            ),
            (diff + "\n          printf 'docs/harmless.md\\0' > \"$changed\""),
        )
        for replacement in mutations:
            with self.subTest(replacement=replacement):
                target = self.root / workflow
                original = target.read_text(encoding="utf-8")
                self.assertIn(diff, original)
                target.write_text(
                    original.replace(diff, replacement, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: shared qualification classifier disconnected" in error
                        for error in errors
                    ),
                    errors,
                )
                target.write_text(original, encoding="utf-8")

    def test_v09_routing_guards_cannot_remove_their_own_full_lane(self):
        for guard in gates.V09_ROUTING_GUARD_EXACT:
            with self.subTest(guard=guard):
                contract = self.root / "contracts/v09-qualification-routing.toml"
                original = contract.read_text(encoding="utf-8")
                token = '  "' + guard + '",\n'
                self.assertIn(token, original)
                contract.write_text(original.replace(token, "", 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: missing required routing guard full qualification: "
                        + guard
                        in error
                        for error in errors
                    ),
                    errors,
                )
                contract.write_text(original, encoding="utf-8")

    def test_v09_executable_harness_cannot_drop_full_routing(self):
        for harness in (
            "tools/acceptance.py",
            "scripts/qualification/v09-adversarial-guest.sh",
        ):
            with self.subTest(harness=harness):
                contract = self.root / "contracts/v09-qualification-routing.toml"
                original = contract.read_text(encoding="utf-8")
                token = '  "' + harness + '",\n'
                self.assertIn(token, original)
                contract.write_text(original.replace(token, "", 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: missing required full-qualification harness: " + harness
                        in error
                        for error in errors
                    ),
                    errors,
                )
                contract.write_text(original, encoding="utf-8")

    def test_v09_executable_harness_pr_filter_cannot_be_removed(self):
        for harness in (
            "tools/acceptance.py",
            "scripts/qualification/v09-adversarial-guest.sh",
        ):
            with self.subTest(harness=harness):
                workflow = self.root / ".github/workflows/v09-qualification.yml"
                original = workflow.read_text(encoding="utf-8")
                token = '      - "' + harness + '"\n'
                self.assertIn(token, original)
                workflow.write_text(original.replace(token, "", 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: untriggered full-qualification path: " + harness in error
                        for error in errors
                    ),
                    errors,
                )
                workflow.write_text(original, encoding="utf-8")

    def test_v09_shared_classifier_must_stay_connected(self):
        self.change(
            ".github/workflows/v09-qualification.yml",
            "full = requires_full_qualification(changed, contract)",
            "full = False",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: shared qualification classifier disconnected" in error
                for error in errors
            ),
            errors,
        )

    def test_v09_commented_classifier_cannot_fake_live_routing(self):
        self.change(
            ".github/workflows/v09-qualification.yml",
            "          full = requires_full_qualification(changed, contract)",
            "          # full = requires_full_qualification(changed, contract)\n"
            "          full = False",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: shared qualification classifier disconnected" in error
                for error in errors
            ),
            errors,
        )

    def test_v09_classifier_result_cannot_be_overwritten(self):
        self.change(
            ".github/workflows/v09-qualification.yml",
            "          full = requires_full_qualification(changed, contract)",
            "          full = requires_full_qualification(changed, contract)\n"
            "          full = False",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: shared qualification classifier disconnected" in error
                for error in errors
            ),
            errors,
        )

    def test_v09_classifier_cannot_be_hidden_in_dead_branch(self):
        self.change(
            ".github/workflows/v09-qualification.yml",
            "          full = requires_full_qualification(changed, contract)",
            "          if False:\n"
            "              full = requires_full_qualification(changed, contract)",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: shared qualification classifier disconnected" in error
                for error in errors
            ),
            errors,
        )

    def test_v09_scope_output_must_forward_classifier_result(self):
        workflow = ".github/workflows/v09-qualification.yml"
        mutations = (
            (
                "      full_qualification: ${{ steps.route.outputs.full_qualification }}",
                "      full_qualification: ${{ 'false' }}",
            ),
            ("        id: route", "        id: harmless"),
        )
        for before, after in mutations:
            with self.subTest(replacement=after):
                target = self.root / workflow
                original = target.read_text(encoding="utf-8")
                self.assertIn(before, original)
                target.write_text(original.replace(before, after, 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: shared qualification classifier disconnected" in error
                        for error in errors
                    ),
                    errors,
                )
                target.write_text(original, encoding="utf-8")

    def test_v09_scope_output_cannot_be_shadowed(self):
        workflow = ".github/workflows/v09-qualification.yml"
        target = self.root / workflow
        original = target.read_text(encoding="utf-8")
        marker = (
            "      full_qualification: ${{ steps.route.outputs.full_qualification }}\n"
        )
        self.assertIn(marker, original)
        target.write_text(
            original.replace(
                marker,
                marker + "      alternate: ${{ 'false' }}\n",
                1,
            ),
            encoding="utf-8",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: shared qualification classifier disconnected" in error
                for error in errors
            ),
            errors,
        )

    def test_v09_classifier_output_must_reflect_classifier_result(self):
        workflow = ".github/workflows/v09-qualification.yml"
        original_write = (
            r"""handle.write(f"full_qualification={'true' if full else 'false'}\n")"""
        )
        for replacement in (
            r'handle.write("full_qualification=false\n")',
            r'handle.write("full_qualification=true\n")',
            r"""handle.write(f"full_qualification={'false' if full else 'true'}\n")""",
            r"""handle.write(f"full_qualification={'true' if not full else 'false'}\n")""",
            r"""print(f"full_qualification={'true' if full else 'false'}")""",
            r"""handle.write(f"qualification={'true' if full else 'false'}\n")""",
        ):
            with self.subTest(replacement=replacement):
                target = self.root / workflow
                original = target.read_text(encoding="utf-8")
                self.assertIn(original_write, original)
                target.write_text(
                    original.replace(original_write, replacement, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: shared qualification classifier disconnected" in error
                        for error in errors
                    ),
                    errors,
                )
                target.write_text(original, encoding="utf-8")

    def test_v09_classifier_output_cannot_be_overwritten(self):
        workflow = ".github/workflows/v09-qualification.yml"
        original_write = (
            r"""handle.write(f"full_qualification={'true' if full else 'false'}\n")"""
        )
        replacement = (
            original_write
            + "\n"
            + '          handle.write("full_qualification=false\\n")'
        )
        self.change(workflow, original_write, replacement)
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v0.9: shared qualification classifier disconnected" in error
                for error in errors
            ),
            errors,
        )

    def test_v09_offline_vm_clients_must_trigger_full_qualification(self):
        for prefix in ("apps/linurad/", "apps/linuractl/", "crates/linura-sdk/"):
            with self.subTest(prefix=prefix):
                contract = self.root / "contracts/v09-qualification-routing.toml"
                workflow = self.root / ".github/workflows/v09-qualification.yml"
                contract_original = contract.read_text(encoding="utf-8")
                workflow_original = workflow.read_text(encoding="utf-8")
                declared = '  "' + prefix + '",\n'
                filter_line = '      - "' + prefix + '**"\n'
                self.assertIn(declared, contract_original)
                self.assertIn(filter_line, workflow_original)
                contract.write_text(
                    contract_original.replace(declared, "", 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: missing required full-qualification prefix: " + prefix
                        in error
                        for error in errors
                    ),
                    errors,
                )
                contract.write_text(contract_original, encoding="utf-8")
                workflow.write_text(
                    workflow_original.replace(filter_line, "", 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: untriggered full-qualification prefix: " + prefix
                        in error
                        for error in errors
                    ),
                    errors,
                )
                workflow.write_text(workflow_original, encoding="utf-8")

    def test_v09_lane_job_graph_must_follow_classifier_output(self):
        workflow = ".github/workflows/v09-qualification.yml"
        mutations = (
            (
                "  scope:\n"
                "    name: v0.9 qualification scope\n"
                "    runs-on: ubuntu-24.04\n",
                "  scope:\n"
                "    name: v0.9 qualification scope\n"
                "    if: false\n"
                "    runs-on: ubuntu-24.04\n",
            ),
            (
                "  offline-reference:\n"
                "    name: v0.9 offline QualificationEnvironment VM\n"
                "    needs: [scope, contract]\n"
                "    if: needs.scope.outputs.full_qualification == 'true'\n",
                "  offline-reference:\n"
                "    name: v0.9 offline QualificationEnvironment VM\n"
                "    needs: [scope, contract]\n"
                "    if: false\n",
            ),
            (
                "  adversarial-security:\n"
                "    name: v0.9 adversarial bootstrap and Q11\n"
                "    needs: [scope, contract]\n",
                "  adversarial-security:\n"
                "    name: v0.9 adversarial bootstrap and Q11\n"
                "    needs: [contract]\n",
            ),
            (
                "  regression-proof:\n"
                "    name: v0.9 exact-source regression proof\n"
                "    needs: [scope, contract]\n"
                "    if: needs.scope.outputs.full_qualification != 'true'\n",
                "  regression-proof:\n"
                "    name: v0.9 exact-source regression proof\n"
                "    needs: [scope, contract]\n"
                "    if: true\n",
            ),
            (
                "  qualification-proof:\n"
                "    name: bind v0.9 qualification evidence\n"
                "    needs: [scope, contract, offline-reference, adversarial-security]\n"
                "    if: needs.scope.outputs.full_qualification == 'true'\n",
                "  qualification-proof:\n"
                "    name: bind v0.9 qualification evidence\n"
                "    needs: [scope, contract, offline-reference]\n"
                "    if: needs.scope.outputs.full_qualification == 'true'\n",
            ),
        )
        target = self.root / workflow
        original = target.read_text(encoding="utf-8")
        for before, after in mutations:
            with self.subTest(replacement=after):
                self.assertIn(before, original)
                target.write_text(original.replace(before, after, 1), encoding="utf-8")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "v0.9: qualification lane job graph disconnected" in error
                        for error in errors
                    ),
                    errors,
                )
                target.write_text(original, encoding="utf-8")

    def test_v09_routing_guard_must_trigger_v09_regression(self):
        self.change(
            ".github/workflows/v09-qualification.yml",
            '      - "tools/check_validation_gates.py"\n',
            "",
        )
        self.assertTrue(
            any(
                "v09: missing critical PR trigger: tools/check_validation_gates.py" in x
                for x in gates.check(self.root)
            )
        )

    def test_every_specialized_lane_must_trigger_on_its_own_workflow(self):
        # Includes the two independent v0.4 fault-qualification lanes.
        for name, (workflow, _) in gates.SPECIALIZED.items():
            with self.subTest(lane=name):
                own_path = '      - "' + workflow + '"\n'
                self.change(workflow, own_path, "")
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        name + ": missing critical PR trigger: " + workflow in error
                        for error in errors
                    ),
                    errors,
                )
                self.change(
                    workflow,
                    "  pull_request:\n    paths:\n",
                    "  pull_request:\n    paths:\n" + own_path,
                )

    def test_guidance_only_does_not_trigger_expensive_v010_runtime(self):
        workflow = ".github/workflows/v010-qualification.yml"
        source = (self.root / workflow).read_text()
        events = gates.section(source, "on")
        assert events is not None
        pr = gates.section(events, "pull_request", 2)
        assert pr is not None
        paths = gates.section(pr, "paths", 4)
        import re

        assert paths is not None
        patterns = re.findall(r'(?m)^      - "([^"]+)"\s*$', paths)
        for guidance in gates.GUIDANCE_EXCLUSIONS["v010"]:
            with self.subTest(path=guidance):
                self.assertFalse(gates.path_selected(guidance, patterns))
        actual_change = "apps/linura-shell/panel/WorkstationPanel.qml"
        self.assertTrue(gates.path_selected(actual_change, patterns))
        # A mixed documentation+code PR must still qualify the real code.
        self.assertTrue(
            any(
                gates.path_selected(p, patterns)
                for p in (*gates.GUIDANCE_EXCLUSIONS["v010"], actual_change)
            )
        )
        self.assertTrue(gates.path_selected(workflow, patterns))

    def test_guidance_only_exclusion_cannot_be_removed(self):
        workflow = ".github/workflows/v010-qualification.yml"
        self.change(workflow, '      - "!apps/linura-shell/AGENTS.md"\n', "")
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "guidance-only change triggers machine qualification" in e
                for e in errors
            ),
            errors,
        )

    def test_negative_filter_cannot_hide_a_critical_source(self):
        workflow = ".github/workflows/v010-qualification.yml"
        self.change(
            workflow,
            '      - "!apps/linura-shell/README.md"\n',
            '      - "!apps/linura-shell/README.md"\n'
            '      - "!apps/linura-shell/bridge/CMakeLists.txt"\n',
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "v010: missing critical PR trigger: apps/linura-shell/bridge/CMakeLists.txt"
                in e
                for e in errors
            ),
            errors,
        )

    def test_later_positive_filter_reincludes_matching_source(self):
        patterns = [
            "apps/linura-shell/**",
            "!apps/linura-shell/**",
            "apps/linura-shell/panel/**",
        ]
        self.assertTrue(
            gates.path_selected(
                "apps/linura-shell/panel/WorkstationPanel.qml", patterns
            )
        )
        self.assertFalse(gates.path_selected("apps/linura-shell/AGENTS.md", patterns))
        self.assertFalse(
            gates.path_selected("apps/linura-shell/tray/SystemTrayView.qml", patterns)
        )

    def test_v09_release_always_uses_full_qualification(self):
        workflow = ".github/workflows/v09-qualification.yml"
        self.change(workflow, "full_qualification=true", "full_qualification=false")
        self.assertTrue(
            any(
                "v0.9 must retain full release qualification" in e
                for e in gates.check(self.root)
            )
        )

    def test_specialized_shell_change_cannot_lose_qualifier(self):
        self.change(
            ".github/workflows/v010-qualification.yml",
            '      - "apps/linura-shell/**"\n',
            "",
        )
        self.assertTrue(
            any("missing critical PR trigger" in x for x in gates.check(self.root))
        )

    def test_inherited_release_qualification_cannot_be_disconnected(self):
        proof = ".github/workflows/trusted-release-proof.yml"
        target = self.root / proof
        for job, workflow in gates.RELEASE_INHERITED.items():
            with self.subTest(job=job):
                source = target.read_text()
                marker = "  " + job + ":\n"
                before, after = source.split(marker, 1)
                expected = "    uses: ./" + workflow + "\n"
                self.assertIn(expected, after)
                target.write_text(
                    before
                    + marker
                    + after.replace(expected, "    uses: ./missing-workflow.yml\n", 1)
                )
                self.assertTrue(
                    any(
                        "release proof missing unconditional inherited qualification: "
                        + job
                        in x
                        for x in gates.check(self.root)
                    )
                )
                target.write_text(source)

    def test_release_build_cannot_drop_inherited_dependency(self):
        proof = ".github/workflows/trusted-release-proof.yml"
        source = (self.root / proof).read_text()
        marker = "  build:"
        prefix, build = source.split(marker, 1)
        self.assertIn("executor-verifier-qualification,", build)
        altered = build.replace("executor-verifier-qualification,", "", 1)
        (self.root / proof).write_text(prefix + marker + altered)
        self.assertTrue(
            any(
                "release proof build missing inherited dependency: "
                "executor-verifier-qualification" in x
                for x in gates.check(self.root)
            )
        )

    def test_release_promotion_cannot_drop_inherited_dependency(self):
        proof = ".github/workflows/trusted-release-proof.yml"
        source = (self.root / proof).read_text()
        marker = "  dispatch-promotion:"
        prefix, dispatch = source.split(marker, 1)
        self.assertIn("executor-verifier-qualification,", dispatch)
        altered = dispatch.replace("executor-verifier-qualification,", "", 1)
        (self.root / proof).write_text(prefix + marker + altered)
        self.assertTrue(
            any(
                "release proof dispatch-promotion missing inherited dependency: "
                "executor-verifier-qualification" in x
                for x in gates.check(self.root)
            )
        )

    def test_release_promotion_cannot_ignore_failed_inherited_qualification(self):
        proof = ".github/workflows/trusted-release-proof.yml"
        self.change(
            proof,
            "needs.durability-qualification.result == 'success'",
            "needs.durability-qualification.result == 'failure'",
        )
        self.assertTrue(
            any(
                "release promotion missing inherited success guard: durability-qualification"
                in x
                for x in gates.check(self.root)
            )
        )

    def test_release_promotion_requires_all_successes_not_an_or(self):
        proof = ".github/workflows/trusted-release-proof.yml"
        target = self.root / proof
        source = target.read_text(encoding="utf-8")
        good = (
            "needs.observation-acceptance.result == 'success' && "
            "needs.plan-preview-acceptance.result == 'success'"
        )
        self.assertIn(good, source)
        for replacement in (
            good.replace(" && ", " || "),
            good.replace(" && ", " && always() || "),
        ):
            with self.subTest(replacement=replacement):
                target.write_text(
                    source.replace(good, replacement, 1), encoding="utf-8"
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "release promotion success guard must be a reviewed conjunction"
                        in e
                        for e in errors
                    ),
                    errors,
                )
        target.write_text(source, encoding="utf-8")

    def test_quoted_event_filters_cannot_skip_required_pr_gates(self):
        workflows = [
            *gates.MANDATORY.values(),
            *(workflow for workflow, _ in gates.SPECIALIZED.values()),
        ]
        for workflow in workflows:
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            for filter_key in ('"branches"', "'types'", '"paths-ignore"'):
                with self.subTest(workflow=workflow, key=filter_key):
                    mutation = original.replace(
                        "  pull_request:\n",
                        "  pull_request:\n    " + filter_key + ": [never]\n",
                        1,
                    )
                    self.assertNotEqual(mutation, original)
                    target.write_text(mutation, encoding="utf-8")
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "every PR" in e
                            if workflow in gates.MANDATORY.values()
                            else "specialized PR event may contain only paths" in e
                            for e in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_specialized_source_binding_is_executable_and_immutable(self):
        for workflow in (
            ".github/workflows/vm-acceptance.yml",
            ".github/workflows/v010-qualification.yml",
        ):
            target = self.root / workflow
            original = target.read_text(encoding="utf-8")
            source_ref = "          ref: ${{ inputs.source_sha || github.event.pull_request.head.sha || github.sha }}\n"
            assert_line = '          test "$(git rev-parse HEAD)" = "$SOURCE_SHA"\n'
            self.assertIn(source_ref, original)
            self.assertIn(assert_line, original)
            for scenario, before, after in (
                ("different checkout", source_ref, "          ref: main\n"),
                (
                    "commented-out assertion",
                    assert_line,
                    '          # test "$(git rev-parse HEAD)" = "$SOURCE_SHA"\n',
                ),
                ("early exit", assert_line, "          exit 0\n" + assert_line),
            ):
                with self.subTest(workflow=workflow, scenario=scenario):
                    target.write_text(
                        original.replace(before, after, 1), encoding="utf-8"
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "missing exact-source executable binding" in e
                            for e in errors
                        ),
                        errors,
                    )
            target.write_text(original, encoding="utf-8")

    def test_display_input_cache_cannot_accept_mutable_or_build_outputs(self):
        original = ".github/workflows/v010-shell-runtime-qualification.yml"
        content = (self.root / original).read_text()
        changes = (
            ("Cache pinned Arch display-build input", "Cache unreviewed image"),
            ("linura-s21-arch-input-v1-", "mutable-arch-latest-"),
            (
                "/arch-d7cc7c86a21b32d6678c001464714f71f4ef7e0d7bbbfca65e99123ac5afc25b.qcow2",
                "/s21-candidate/",
            ),
            (
                "      - name: Cache pinned Arch display-build input",
                "      - name: Cache pinned Arch display-build input\n        if: false",
            ),
        )
        for old, new in changes:
            with self.subTest(old=old):
                path = self.root / original
                self.assertIn(old, content)
                path.write_text(content.replace(old, new, 1))
                errors = gates.check(self.root)
                self.assertTrue(
                    any("cache must select only" in e for e in errors), errors
                )
        path.write_text(content)

    def test_ordinary_release_diagnostic_must_use_three_isolated_boot_records(self):
        path = self.root / ".github/workflows/v010-shell-runtime-qualification.yml"
        original = path.read_text()
        command = (
            'run_layout_case "$case_id-$attempt" "$case_id" '
            "--diagnostic-ordinary-release || result=1"
        )
        block = "for attempt in 1 2 3; do\n              " + command
        self.assertIn(block, original)
        for substitute in (
            block.replace("1 2 3", "1"),
            block.replace("-$attempt", ""),
            block.replace("--diagnostic-ordinary-release", "--diagnostic-unlocked"),
            block.replace(" || result=1", " || true"),
            block.replace(" || result=1", ""),
        ):
            with self.subTest(substitute=substitute):
                path.write_text(original.replace(block, substitute, 1))
                errors = gates.check(self.root)
                self.assertTrue(any("layout-cases:" in e for e in errors), errors)
        path.write_text(original)

    def test_focused_cases_cannot_bypass_inventory_or_level_a(self):
        path = self.root / ".github/workflows/v010-shell-runtime-qualification.yml"
        original = path.read_text()
        for old, new in (
            (
                "python3 -I -S qualification/v010/session-security/qualify-s21-layout.py "
                '--list-diagnostic-cases "$S21_DIAGNOSTIC_CASE" > /dev/null',
                "true",
            ),
            (
                'run_layout_case "$case_id" "$case_id" || result=1',
                'run_layout_case "$case_id" "$case_id" || true',
            ),
            (
                '"$LINURA_WORK_DIR/s21-case-diagnostic/$case_id" --diagnostic-case "$case_id" || result=1',
                '"$LINURA_WORK_DIR/s21-case-diagnostic/$case_id" --require-level-a || result=1',
            ),
            (
                "steps.s21_layout_run.outcome == 'failure' && inputs.s21_diagnostic_case",
                "true",
            ),
        ):
            with self.subTest(old=old):
                self.assertIn(old, original)
                path.write_text(original.replace(old, new, 1))
                errors = gates.check(self.root)
                self.assertTrue(any("layout-cases:" in e for e in errors), errors)
        path.write_text(original)

    def test_display_build_cannot_be_substituted_or_skipped(self):
        path = self.root / ".github/workflows/v010-shell-runtime-qualification.yml"
        original = path.read_text()
        marker = (
            "      - name: Build exact-source display integration with pinned Arch SDK"
        )
        for before, after in (
            (marker, marker + "\n        if: false"),
            (marker, marker + "\n        continue-on-error: true"),
            (
                "python3 tools/hyprland_display_build.py ci-build",
                "true # build skipped",
            ),
            (
                "--acceleration kvm --memory-mib 4096 --jobs 1",
                "--acceleration tcg --memory-mib 4096 --jobs 1",
            ),
        ):
            with self.subTest(after=after):
                self.assertIn(before, original)
                path.write_text(original.replace(before, after, 1))
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "display build: pinned SDK/compositor build" in e
                        or "required qualification step guard" in e
                        for e in errors
                    ),
                    errors,
                )
        path.write_text(original)

    def test_s21_storage_bootstrap_cannot_replace_the_native_guest(self):
        self.change(
            ".github/workflows/v010-shell-runtime-qualification.yml",
            "python3 -I -S qualification/v010/session-security/qualify-s21-storage.py",
            "true",
        )
        errors = gates.check(self.root)
        self.assertIn(
            "S21 managed storage bootstrap requires its isolated opt-in KVM route",
            errors,
        )

    def test_s21_kernel_diagnostic_cannot_skip_level_a_runtime(self):
        path = self.root / ".github/workflows/v010-shell-runtime-qualification.yml"
        original = path.read_text()
        for job in ("runtime", "display-build"):
            with self.subTest(job=job):
                body = gates.section(gates.section(original, "jobs") or "", job, 2)
                assert body is not None
                route = next(
                    line for line in body.splitlines() if line.startswith("    if: ")
                )
                self.assertIn(" || inputs.s21_require_level_a", route)
                path.write_text(
                    original.replace(
                        route, route.replace(" || inputs.s21_require_level_a", ""), 1
                    )
                )
                errors = gates.check(self.root)
                self.assertTrue(
                    any(f"v0.10 shell-runtime {job}:" in error for error in errors),
                    errors,
                )
        path.write_text(original)

    def test_s21_kernel_diagnostic_requires_independent_verification(self):
        self.change(
            ".github/workflows/v010-shell-runtime-qualification.yml",
            'verify_case(Path.cwd(), KERNEL, source, {"substrate": substrate}, Path(report))',
            "pass",
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "missing independent exact-source connector verification" in error
                for error in errors
            ),
            errors,
        )

    def test_reused_compositor_build_cannot_enter_final_qualification(self):
        self.change(
            ".github/workflows/v010-shell-runtime-qualification.yml",
            '[[ "$GITHUB_EVENT_NAME" == workflow_dispatch && "$OTHER_S21_ROUTES" == false ]]',
            '[[ "$GITHUB_EVENT_NAME" == workflow_dispatch ]]',
        )
        self.assertTrue(
            any(
                "compositor reuse is restricted to focused manual diagnostics" in error
                for error in gates.check(self.root)
            )
        )

    def test_native_write_candidate_requires_the_same_build_attempt(self):
        path = self.root / ".github/workflows/v010-shell-runtime-qualification.yml"
        original = path.read_text()
        for before, after in (
            (
                "${{ steps.display_build.outputs.native_write_faults || steps.display_reuse.outputs.native_write_faults }}",
                "${{ inputs.s21_native_layout }}",
            ),
            (
                "if: needs.display-build.outputs.native_write_faults == 'true'",
                "if: always()",
            ),
            (
                "-attempt-${{ github.run_attempt }}-unqualified-write-fault-candidate",
                "-unqualified-write-fault-candidate",
            ),
        ):
            with self.subTest(after=after):
                self.assertIn(before, original)
                path.write_text(original.replace(before, after, 1))
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "fault candidate must bind this exact workflow attempt" in error
                        for error in errors
                    ),
                    errors,
                )
        path.write_text(original)

    def test_native_write_candidate_is_confined_to_fault_cases(self):
        path = self.root / ".github/workflows/v010-shell-runtime-qualification.yml"
        original = path.read_text()
        for before, after in (
            (
                'case_work_dir="${S21_FAULT_WORK_DIR:?}" ;;',
                'case_work_dir="$LINURA_WORK_DIR" ;;',
            ),
            ('--build-mode "$build_mode"', "--build-mode native-write-faults"),
            ('"${fault_bindings[@]}" "$@"', '"$@"'),
        ):
            with self.subTest(after=after):
                self.assertIn(before, original)
                path.write_text(original.replace(before, after, 1))
                errors = gates.check(self.root)
                self.assertTrue(
                    any("layout-cases:" in error for error in errors), errors
                )
        path.write_text(original)

    def test_native_compositor_handoff_cannot_use_another_attempt_or_skip_verification(
        self,
    ):
        path = self.root / ".github/workflows/v010-shell-runtime-qualification.yml"
        original = path.read_text()
        for before, after in (
            ("needs: [substrate, display-build]", "needs: substrate"),
            (
                "-attempt-${{ github.run_attempt }}-unqualified-candidate",
                "-unqualified-candidate",
            ),
            ("          if-no-files-found: error", "          if-no-files-found: warn"),
            (
                "python3 tools/hyprland_display_candidate.py",
                "true # candidate unchecked",
            ),
            (
                '--candidate "$LINURA_WORK_DIR/s21-candidate" --source-sha "$SOURCE_SHA"',
                '--candidate "$LINURA_WORK_DIR/s21-candidate" --source-sha stale',
            ),
            (
                "      - name: Verify exact-source compositor candidate before runtime",
                "      - name: Verify exact-source compositor candidate before runtime\n        if: false",
            ),
            (
                "      - name: Download this workflow attempt's compositor candidate",
                "      - name: Download this workflow attempt's compositor candidate\n        continue-on-error: true",
            ),
        ):
            with self.subTest(after=after):
                self.assertIn(before, original)
                path.write_text(original.replace(before, after, 1))
                errors = gates.check(self.root)
                self.assertTrue(
                    any(
                        "native runtime:" in error
                        or "required qualification step guard" in error
                        for error in errors
                    ),
                    errors,
                )
        path.write_text(original)

    def test_reusable_shell_runtime_jobs_require_exact_source(self):
        workflow = ".github/workflows/v010-shell-runtime-qualification.yml"
        target = self.root / workflow
        original = target.read_text(encoding="utf-8")
        source_ref = "          ref: ${{ inputs.source_sha || github.sha }}\n"
        assert_line = '          test "$(git rev-parse HEAD)" = "$SOURCE_SHA"\n'
        self.assertEqual(original.count(source_ref), 5)
        self.assertEqual(original.count(assert_line), 6)
        for job, assertion in (
            ("substrate", "Assert exact source and substrate contract"),
            ("runtime", "Assert exact source and runtime contract"),
            ("display-build", "Assert exact source and display build contract"),
            ("kernel-hotplug", "Assert exact source for S21 kernel hotplug"),
            ("layout-cases", "Assert exact source for S21 display effects"),
        ):
            prefix, body = original.split("  " + job + ":\n", 1)
            step = f"      - name: {assertion}\n"
            for scenario, before, after in (
                ("changed ref", source_ref, "          ref: main\n"),
                (
                    "missing assertion",
                    assert_line,
                    '          # test "$(git rev-parse HEAD)" = "$SOURCE_SHA"\n',
                ),
                ("early success", assert_line, "          exit 0\n" + assert_line),
                (
                    "conditional assertion",
                    step,
                    step + "        if: false\n",
                ),
            ):
                with self.subTest(job=job, scenario=scenario):
                    self.assertIn(before, body)
                    target.write_text(
                        prefix + "  " + job + ":\n" + body.replace(before, after, 1),
                        encoding="utf-8",
                    )
                    errors = gates.check(self.root)
                    self.assertTrue(
                        any(
                            "v0.10 shell-runtime "
                            + job
                            + ": missing exact-source executable binding"
                            in e
                            for e in errors
                        ),
                        errors,
                    )
        target.write_text(original, encoding="utf-8")

    def test_reusable_shell_runtime_environment_cannot_be_overridden(self):
        workflow = ".github/workflows/v010-shell-runtime-qualification.yml"
        target = self.root / workflow
        original = target.read_text(encoding="utf-8")
        self.assertIn(
            "  SOURCE_SHA: ${{ inputs.source_sha || github.sha }}\n", original
        )
        target.write_text(
            original.replace(
                "  SOURCE_SHA: ${{ inputs.source_sha || github.sha }}\n",
                "  SOURCE_SHA: ${{ github.sha }}\n",
                1,
            ),
            encoding="utf-8",
        )
        self.assertTrue(
            any("exact-source environment" in e for e in gates.check(self.root))
        )

    def test_s21_guest_authority_build_requires_the_checked_out_source(self):
        self.change(
            ".github/workflows/v010-shell-runtime-qualification.yml",
            'LINURA_S21_QUALIFICATION_SOURCE_SHA="$SOURCE_SHA"',
            'LINURA_S21_QUALIFICATION_SOURCE_SHA="${GITHUB_SHA}"',
        )
        self.assertTrue(
            any(
                "layout-cases: missing exact-source executable binding" in error
                for error in gates.check(self.root)
            )
        )

    def test_s21_runner_cannot_skip_cases_from_its_canonical_inventory(self):
        self.change(
            ".github/workflows/v010-shell-runtime-qualification.yml",
            'for case_id in "${cases[@]}"; do',
            'for case_id in "${cases[0]}"; do',
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any(
                "layout-cases: missing exact-source executable binding" in e
                for e in errors
            ),
            errors,
        )

    def test_xtask_tests_cannot_be_replaced_with_a_comment(self):
        self.change(
            "tools/xtask/src/main.rs",
            '    run(\n        "cargo",\n'
            '        &["test", "--workspace", "--all-features", "--locked"],\n'
            "    )?;\n",
            '    // run("cargo", &["test", "--workspace", '
            '"--all-features", "--locked"])?;\n',
        )
        errors = gates.check(self.root)
        self.assertTrue(
            any("canonical xtask execution sequence changed" in e for e in errors),
            errors,
        )

    def test_exact_source_assertion_cannot_be_removed(self):
        self.change(
            ".github/workflows/vm-acceptance.yml",
            'test "$(git rev-parse HEAD)" = "$SOURCE_SHA"',
            "true",
        )
        self.assertTrue(
            any(
                "missing exact-source executable binding" in x
                for x in gates.check(self.root)
            )
        )

    def test_glob_does_not_cross_directories_without_double_star(self):
        self.assertTrue(
            gates.path_matches(
                "crates/linura-control/src/lib.rs", "crates/linura-control/**"
            )
        )
        self.assertFalse(
            gates.path_matches(
                "crates/linura-control/src/lib.rs", "crates/linura-control/*"
            )
        )


if __name__ == "__main__":
    unittest.main()
