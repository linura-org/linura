"""Adversarial tests for complete tracked-format classification and parser routing."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tools import check_tracked_formats as formats

ROOT = Path(__file__).resolve().parents[2]


def fixture(files: dict[str, bytes], root: Path) -> None:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for name, data in files.items():
        source = root / name
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(data)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)


class TrackedFormatsTests(unittest.TestCase):
    def test_real_repository_has_no_unclassified_tracked_files(self) -> None:
        inventory = formats.tracked(ROOT)
        self.assertTrue(inventory)
        for path in inventory:
            with self.subTest(path=path):
                self.assertNotEqual(
                    formats.classify(path, (ROOT / path).read_bytes()),
                    "unclassified",
                )

    def test_only_the_pinned_aquamarine_notice_is_plain_text(self) -> None:
        path = Path("apps/linura-hyprland-display/LICENSE.aquamarine")
        notice = (ROOT / path).read_bytes()
        self.assertEqual(formats.classify(path, notice), "text")
        self.assertEqual(
            formats.classify(Path("apps/other") / path.name, notice), "unclassified"
        )

    def test_native_security_owner_build_classified_without_generic_exception(
        self,
    ) -> None:
        path = Path("apps/linura-shell/security-owner/CMakeLists.txt")
        self.assertEqual(formats.classify(path, (ROOT / path).read_bytes()), "build")
        self.assertEqual(
            formats.classify(
                Path("apps/unknown/CMakeLists.txt"),
                b"cmake_minimum_required(VERSION 3.24)\n",
            ),
            "unclassified",
        )

    def test_native_identity_test_is_classified_without_allowing_unknown_cmake(self):
        path = Path("apps/linura-hyprland-display/tests/integration_identity.cmake")
        self.assertEqual(formats.classify(path, (ROOT / path).read_bytes()), "build")
        self.assertEqual(
            formats.classify(
                Path("unreviewed/test.cmake"), b"message(FATAL_ERROR x)\n"
            ),
            "unclassified",
        )

    def test_reviewed_development_container_inputs_are_explicit_not_globally_allowed(
        self,
    ) -> None:
        for name, kind in (
            ("tools/codex/container/Dockerfile", "build"),
            ("tools/codex/container/.dockerignore", "text"),
            ("tools/codex/container/ubuntu-snapshot.list", "text"),
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    formats.classify(Path(name), (ROOT / name).read_bytes()), kind
                )
        for name in (
            "tools/other/Dockerfile",
            "tools/other/.dockerignore",
            "tools/other/ubuntu-snapshot.list",
        ):
            self.assertEqual(formats.classify(Path(name), b"data\n"), "unclassified")

    def test_canonical_recovery_vector_is_explicit_text_not_a_fixture_exemption(self):
        for name in ("original-baseline.txt", "original-finalization.txt"):
            path = Path("crates/linura-core/src/display_recovery/fixtures") / name
            with self.subTest(name=name):
                content = (ROOT / path).read_bytes()
                self.assertEqual(formats.classify(path, content), "text")
                self.assertEqual(formats.format_errors(path, content, "text"), [])
                for neighbor in (
                    path.with_name("unchecked.txt"),
                    Path("crates/other/fixtures") / name,
                ):
                    self.assertEqual(
                        formats.classify(neighbor, b"LNRI:1;\n"), "unclassified"
                    )

    def test_reviewed_v06_matrix_inventory_is_explicit_text(self) -> None:
        path = Path("tests/acceptance/v06/fault-matrix.txt")
        content = (ROOT / path).read_bytes()
        self.assertEqual(formats.classify(path, content), "text")
        self.assertEqual(formats.format_errors(path, content, "text"), [])
        for neighbor in (
            path.with_name("unchecked.txt"),
            Path("tests/acceptance/unreviewed/fault-matrix.txt"),
        ):
            self.assertEqual(formats.classify(neighbor, b"unchecked\n"), "unclassified")

    def test_root_notice_is_explicit_plain_text(self) -> None:
        path = Path("NOTICE")
        content = (ROOT / path).read_bytes()
        self.assertEqual(formats.classify(path, content), "text")
        self.assertEqual(formats.format_errors(path, content, "text"), [])
        self.assertEqual(
            formats.classify(Path("unreviewed/NOTICE"), content), "unclassified"
        )
        for invalid in (b"no final newline", b"bad\r\n", b"bad\0\n", b"\xff\n"):
            with self.subTest(content=invalid):
                self.assertTrue(formats.format_errors(path, invalid, "text"))

    def test_unknown_extension_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fixture({"new.unknown": b"arbitrary\n"}, root)
            errors = formats.check(root, "/missing/prettier")
            self.assertTrue(any("unclassified tracked format" in e for e in errors))

    def test_symlinked_source_and_parent_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "repo"
            root.mkdir()
            fixture({"dir/a.json": b"{}\n"}, root)
            outside = Path(temp) / "outside"
            (root / "dir").rename(outside)
            (root / "dir").symlink_to(outside, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "symlinked tracked source"):
                formats.tracked(root)

    def test_executable_toolchain_contract_is_rejected_from_git_index(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contract = "tools/codex/versions.env"
            fixture({contract: b"RUST_VERSION=1.98.0\n"}, root)
            (root / contract).chmod(0o755)
            subprocess.run(["git", "-C", str(root), "add", contract], check=True)
            with self.assertRaisesRegex(ValueError, "executable tracked toolchain"):
                formats.tracked(root)

    def test_storage_quarantine_requires_all_reviewed_boot_inputs(self) -> None:
        self.assertEqual(len(formats.STORAGE_BOOT_INPUTS), 3)
        inventory = set(formats.tracked(ROOT))
        for name in formats.STORAGE_BOOT_INPUTS:
            path = Path(name)
            with self.subTest(path=name):
                self.assertIn(path, inventory)
                data = (ROOT / path).read_bytes()
                kind = formats.classify(path, data)
                self.assertEqual(kind, "storage-boot")
                self.assertEqual(formats.format_errors(path, data, kind), [])
                self.assertTrue(formats.format_errors(path, data + b"extra\n", kind))
                self.assertNotEqual(
                    formats.classify(Path("other") / path.name, data), kind
                )

    def test_storage_observer_units_are_pinned_and_parsed(self) -> None:
        inventory = set(formats.tracked(ROOT))
        for filename, old, new in (
            (
                "linura-storage-quarantine.socket",
                b"SocketMode=0600",
                b"SocketMode=0660",
            ),
            (
                "linura-storage-quarantine@.service",
                b"DevicePolicy=closed",
                b"DevicePolicy=auto",
            ),
            ("91-linura-devtmpfs.conf", b"char-usb_device m", b"char-usb_device rwm"),
            ("90-linura-storage.conf", b"block-virtblk rw", b"block-* rwm"),
            ("linura-storage-record.socket", b"SocketMode=0660", b"SocketMode=0666"),
            (
                "linura-storage-record@.service",
                b"PrivateDevices=yes",
                b"PrivateDevices=no",
            ),
        ):
            path = Path("packaging/udisks2") / filename
            self.assertIn(path, inventory)
            data = (ROOT / path).read_bytes()
            self.assertIn(old, data)
            self.assertEqual(formats.classify(path, data), "ini")
            self.assertEqual(formats.format_errors(path, data, "ini"), [])
            for bad in (data.replace(old, new), data + b"ExecStart=/bin/false\n"):
                self.assertTrue(
                    any(
                        "unreviewed storage observer" in e
                        for e in formats.format_errors(path, bad, "ini")
                    )
                )
        self.assertEqual(
            formats.classify(Path("other.socket"), b"[Socket]\n"), "unclassified"
        )
        self.assertTrue(
            formats.format_errors(
                Path("other.service"),
                b"[Service]\nSystemCallFilter=a\nSystemCallFilter=b\n",
                "ini",
            )
        )

    def test_protected_digest_tamper_fails(self) -> None:
        name = next(iter(formats.FROZEN_FORMAT_INPUTS))
        result = formats.format_errors(Path(name), b"changed\n", "protected")
        self.assertTrue(any("digest changed" in error for error in result))

    def test_structured_format_parsers_reject_corruption(self) -> None:
        examples = (
            ("broken.json", b"{not json}\n", "json"),
            ("duplicate.json", b'{"key": 1, "key": 2}\n', "json"),
            ("nan.json", b'{"value": NaN}\n', "json"),
            ("infinity.json", b'{"value": Infinity}\n', "json"),
            ("negative_infinity.json", b'{"value": -Infinity}\n', "json"),
            ("broken.toml", b"a = [\n", "toml"),
            ("broken.xml", b"<root>\n", "xml"),
            ("broken.ini", b"this is not ini\n", "ini"),
            ("invalid.service", b"[Service]\nExecStart /bin/true\n", "ini"),
            ("invalid.desktop", b"[Desktop Entry]\nExec /bin/true\n", "ini"),
            ("invalid.hook", b"[Action]\nExec /bin/true\n", "arch-hook"),
            (
                "continuation.service",
                b"[Service]\nExecStart=/bin/true\n BadDirective no equals\n",
                "ini",
            ),
            (
                "continuation.desktop",
                b"[Desktop Entry]\nExec=/bin/true\n Undeclared flag\n",
                "ini",
            ),
            (
                "continuation.editorconfig",
                b"root = true\n[*]\nindent_style = tab\n invalid continuation\n",
                "editorconfig",
            ),
            (
                "continuation.hook",
                b"[Action]\nExec=/bin/true\n PretendFlag\n",
                "arch-hook",
            ),
            (
                "indented_assignment.service",
                b"[Service]\nExecStart=/bin/true\n User=root\n",
                "ini",
            ),
            (
                "repeated_section.service",
                b"[Service]\nUser=one\n[Service]\nUser=two\n",
                "ini",
            ),
            (
                "repeated.service",
                b"[Service]\nExecStart=/bin/true\nExecStart=/bin/false\n",
                "ini",
            ),
            ("versions.env", b"A=1\nA=2\n", "env"),
            ("packages.linura", b"valid\nvalid\n", "packages"),
            ("linura-authority.conf", b"u unauthorized extra\n", "sysusers"),
        )
        for name, data, kind in examples:
            with self.subTest(name=name):
                self.assertTrue(formats.format_errors(Path(name), data, kind))

    def test_structured_json_accepts_distinct_nested_keys(self) -> None:
        data = b'{"left": {"id": 1}, "right": {"id": 2}}\n'
        self.assertEqual(formats.format_errors(Path("good.json"), data, "json"), [])

    def test_systemd_multivalue_directives_are_explicit(self) -> None:
        unit = (
            b"[Service]\nEnvironment=APP=one\nEnvironment=MODE=two\n"
            b"LoadCredential=token:/run/one\nLoadCredential=key:/run/two\n"
        )
        self.assertEqual(
            formats.format_errors(Path("example.service"), unit, "ini"), []
        )
        for key in ("ExecStart", "User", "Group"):
            invalid = f"[Service]\n{key}=first\n{key}=second\n".encode()
            with self.subTest(key=key):
                self.assertTrue(
                    formats.format_errors(Path("example.service"), invalid, "ini")
                )

    def test_systemd_path_globs_repeat_without_relaxing_other_directives(self) -> None:
        valid = (
            b"[Path]\nPathExistsGlob=/run/user/%i/wayland-[0-9]\n"
            b"PathExistsGlob=/run/user/%i/wayland-[0-9]*[0-9]\n"
            b"Unit=linura-security-owner@%i.service\n"
        )
        self.assertEqual(formats.format_errors(Path("native.path"), valid, "ini"), [])
        for field in ("Unit", "TriggerLimitBurst", "PathExists"):
            with self.subTest(field=field):
                invalid = valid + f"{field}=first\n{field}=second\n".encode()
                self.assertTrue(
                    formats.format_errors(Path("native.path"), invalid, "ini")
                )
        self.assertTrue(formats.format_errors(Path("native.service"), valid, "ini"))

    def test_pacman_only_allows_explicit_valueless_options(self) -> None:
        content = b"[options]\nColor\nArchitecture = auto\n"
        self.assertEqual(
            formats.format_errors(Path("pacman.conf"), content, "pacman"), []
        )
        self.assertTrue(formats.format_errors(Path("example.service"), content, "ini"))

    def test_arch_hook_allows_only_reviewed_bare_directive(self) -> None:
        valid = (
            b"[Trigger]\nOperation = Install\nOperation = Upgrade\n"
            b"Target = one\nTarget = two\n[Action]\nAbortOnFail\n"
        )
        self.assertEqual(
            formats.format_errors(Path("upgrade.hook"), valid, "arch-hook"), []
        )
        corrupt = valid.replace(b"AbortOnFail", b"Exec /bin/true")
        self.assertTrue(
            formats.format_errors(Path("upgrade.hook"), corrupt, "arch-hook")
        )

    def test_existing_policy_and_conf_formats_are_explicit(self) -> None:
        for path, expected in {
            **formats.CONF_KINDS,
            **dict.fromkeys(formats.POLKIT_RULES, "babel"),
        }.items():
            with self.subTest(path=path):
                self.assertEqual(
                    formats.classify(Path(path), (ROOT / path).read_bytes()),
                    expected,
                )
        self.assertEqual(
            formats.classify(
                Path("packaging/arch/archiso/pacman.conf"),
                (ROOT / "packaging/arch/archiso/pacman.conf").read_bytes(),
            ),
            "pacman",
        )
        self.assertEqual(
            formats.classify(Path("unreviewed.conf"), b"[Unit]\nTest=1\n"),
            "unclassified",
        )
        self.assertEqual(
            formats.classify(Path("unreviewed.rules"), b"polkit.addRule(() => {});\n"),
            "unclassified",
        )

    def test_sql_schema_inputs_are_explicit_text(self) -> None:
        for path in [
            "crates/linura-persistence-sqlite/src/protective_lock_settings_schema.sql",
            "crates/linura-persistence-sqlite/src/request_journal_schema.sql",
            "crates/linura-persistence-sqlite/src/request_inventory_schema.sql",
        ]:
            with self.subTest(path=path):
                self.assertEqual(
                    formats.classify(Path(path), (ROOT / path).read_bytes()),
                    "text",
                )

    def test_display_entry_sysusers_contract_is_exact_and_memberless(self):
        path = Path("packaging/sysusers.d/linura-display-entry.conf")
        content = (ROOT / path).read_bytes()
        self.assertEqual(formats.classify(path, content), "sysusers-display-entry")
        self.assertEqual(
            formats.format_errors(path, content, "sysusers-display-entry"), []
        )
        for invalid in (
            b"g linura-display-entry 0 -\n",
            b"u linura-display-entry - -\n",
            b"g other - -\n",
            b"g linura-display-entry - - user\n",
            b"g linura-display-entry - -\ng other - -\n",
            b"",
        ):
            with self.subTest(invalid=invalid):
                self.assertTrue(
                    formats.format_errors(path, invalid, "sysusers-display-entry")
                )
        self.assertEqual(
            formats.classify(Path("packaging/sysusers.d/unreviewed.conf"), content),
            "unclassified",
        )
        self.assertTrue(
            formats.format_errors(
                Path("packaging/sysusers.d/linura-authority.conf"), content, "sysusers"
            )
        )

    def test_s17_inputs_are_narrowly_classified(self) -> None:
        expected = {
            "qualification/v010/session-security/CMakeLists.txt": "build",
            "qualification/v010/session-security/fixtures/linura-s17-qualification.pam": "text",
            "qualification/v010/session-security/fixtures/s17-hyprland.conf": "text",
            "packaging/systemd/system/linura-security-owner@.path": "ini",
        }
        for name, kind in expected.items():
            with self.subTest(path=name):
                self.assertEqual(
                    formats.classify(Path(name), (ROOT / name).read_bytes()), kind
                )
        self.assertEqual(
            formats.classify(Path("unreviewed/CMakeLists.txt"), b"project(fake)\n"),
            "unclassified",
        )
        self.assertEqual(
            formats.classify(Path("unreviewed/Dockerfile"), b"FROM scratch\n"),
            "unclassified",
        )

    def test_embedded_compose_inputs_are_explicit_text(self) -> None:
        for path in [
            "apps/linura-shell/security-owner/compose/LICENSE",
            "apps/linura-shell/security-owner/compose/en_US.UTF-8",
        ]:
            with self.subTest(path=path):
                self.assertEqual(
                    formats.classify(Path(path), (ROOT / path).read_bytes()),
                    "text",
                )

    def test_sysusers_identity_is_policy_bound(self) -> None:
        valid = (
            b'u linura-authority - "Linura managed mutation authority" '
            b"/var/lib/linura-authority /usr/sbin/nologin\n"
        )
        self.assertEqual(
            formats.format_errors(Path("linura-authority.conf"), valid, "sysusers"),
            [],
        )
        wrong = valid.replace(b"linura-authority", b"other-authority")
        self.assertTrue(
            formats.format_errors(Path("linura-authority.conf"), wrong, "sysusers")
        )

    def test_module_entrypoint_can_be_imported(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "tools.check_tracked_formats", "--help"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--prettier", result.stdout)

    def test_tracked_bytes_are_not_mutated(self) -> None:
        real_run = subprocess.run
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            data = b"hello   \n"
            fixture({"README.md": data}, root)
            with (
                mock.patch.object(
                    formats.shutil, "which", return_value="/tool/prettier"
                ),
                mock.patch.object(formats, "prettier_errors", return_value=[]),
                mock.patch.object(
                    formats.subprocess, "run", wraps=subprocess.run
                ) as run,
            ):

                def version_or_git(*args, **kwargs):
                    if args[0][0] == "/tool/prettier":
                        return subprocess.CompletedProcess(args[0], 0, "3.6.2\n", "")
                    return real_run(*args, **kwargs)

                run.side_effect = version_or_git
                self.assertEqual(formats.check(root, "prettier"), [])
            self.assertEqual((root / "README.md").read_bytes(), data)

    def test_prettier_command_denies_ignore_and_option_injection(self) -> None:
        with mock.patch.object(formats.subprocess, "run") as call:
            call.return_value = subprocess.CompletedProcess([], 0, "", "")
            formats.prettier_errors(
                Path("/tmp"),
                "/pinned/prettier",
                [Path("--write=.md"), Path("nested/doc.md")],
                "markdown",
            )
            args, kwargs = call.call_args
            self.assertIn("--ignore-path=/dev/null", args[0])
            self.assertIn("--with-node-modules", args[0])
            self.assertEqual(args[0][-2:], ["./--write=.md", "./nested/doc.md"])
            self.assertEqual(args[0][args[0].index("--") + 1 :], args[0][-2:])
            self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
            self.assertNotIn("--write", args[0])
            self.assertNotIn("--check", args[0])

    def test_prettier_nonzero_exit_fails(self) -> None:
        with mock.patch.object(formats.subprocess, "run") as call:
            call.return_value = subprocess.CompletedProcess([], 2, "", "parse error")
            errors = formats.prettier_errors(
                Path("/tmp"), "/pinned/prettier", [Path("bad.yml")], "yaml"
            )
            self.assertTrue(any("rejected" in error for error in errors))

    def test_required_canonical_ci_step_is_non_optional(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertEqual(workflow.count("python3 -m tools.check_tracked_formats"), 1)
        body = workflow.split(
            "      - name: Verify pinned multilingual formatting\n", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn("python3 tools/check_multilanguage_formatting.py", body)
        self.assertIn("python3 -m tools.check_tracked_formats", body)
        self.assertIn("set -euo pipefail", body)
        self.assertNotIn("continue-on-error", body)
        self.assertNotIn("|| true", body)
        self.assertNotIn("        if:", body)


if __name__ == "__main__":
    unittest.main()
