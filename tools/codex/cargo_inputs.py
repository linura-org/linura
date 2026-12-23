#!/usr/bin/env python3
"""Prepare and verify the workspace's locked inputs in Cargo's own cache."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[2]


class MissingArchive(ValueError):
    pass


def cargo_home(root: Path, env: Mapping[str, str]) -> Path:
    """Match the setup and task wrappers, which run Cargo at the workspace root."""
    return root / (env.get("CARGO_HOME") or Path(env["HOME"]) / ".cargo")


def package_key(package: dict[str, str]) -> tuple[str, str, str]:
    return package["name"], package["version"], package["source"]


def verify_archives(lock: bytes, metadata: dict, home: Path) -> int:
    locked = {
        package_key(package): package
        for package in tomllib.loads(lock.decode())["package"]
        if "source" in package
    }
    resolved = {
        package_key(package): Path(package["manifest_path"])
        for package in metadata["packages"]
        if package["source"] is not None
    }
    if locked.keys() != resolved.keys():
        names = sorted(
            f"{name} {version}" for name, version, _ in locked.keys() ^ resolved.keys()
        )
        raise ValueError(
            f"all-target Cargo graph differs from Cargo.lock: {', '.join(names)}"
        )

    registry = home.resolve() / "registry"
    for (name, version, source), package in locked.items():
        if source.startswith("git+"):
            # Cargo's locked resolution checks the pinned commit for Git inputs.
            continue
        checksum = package.get("checksum", "")
        if not source.startswith(("registry+", "sparse+")) or not re.fullmatch(
            r"[0-9a-f]{64}", checksum
        ):
            raise ValueError(f"unsupported locked Cargo input: {name} {version}")
        crate = f"{name}-{version}"
        manifest = resolved[name, version, source].resolve()
        parts = manifest.relative_to(registry / "src").parts
        if len(parts) != 3 or parts[1:] != (crate, "Cargo.toml"):
            raise ValueError(f"Cargo selected an unsupported cache path for {crate}")
        archive = registry / "cache" / parts[0] / f"{crate}.crate"
        try:
            with archive.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
        except FileNotFoundError as exc:
            raise MissingArchive(f"missing locked Cargo archive: {archive}") from exc
        if digest != checksum:
            raise ValueError(f"Cargo archive checksum mismatch: {archive}")
    return len(locked)


def check_inputs(root: Path, cargo: str, *, provision: bool) -> int:
    env = os.environ.copy()
    home = cargo_home(root, env)
    env["CARGO_HOME"] = str(home)
    env["RUSTUP_AUTO_INSTALL"] = "0"
    lock_path = root / "Cargo.lock"
    lock = lock_path.read_bytes()
    # Metadata has no target filter here. Unlike fetch, it does not use a
    # configured build.target to narrow downloads. It also names the registry
    # Cargo actually resolved, so another registry's cache cannot mask a miss.
    command = [
        cargo,
        "--config",
        'cache.auto-clean-frequency="never"',
        "metadata",
        "--locked",
        "--all-features",
        "--format-version",
        "1",
    ]

    def metadata(*, offline: bool, quiet: bool = False) -> dict:
        return json.loads(
            subprocess.check_output(
                command + (["--offline"] if offline else []),
                cwd=root,
                env=env,
                stdin=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL if quiet else None,
                timeout=120 if offline else 600,
            )
        )

    try:
        count = verify_archives(lock, metadata(offline=True, quiet=provision), home)
    except (subprocess.CalledProcessError, MissingArchive):
        if not provision:
            raise
        print(f"Preparing locked Cargo inputs in {home}", flush=True)
        metadata(offline=False)
        count = verify_archives(lock, metadata(offline=True), home)

    if lock_path.read_bytes() != lock:
        raise ValueError("Cargo.lock changed while checking dependency inputs")
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("verify", "provision"))
    parser.add_argument("--cargo", default="cargo", help="selected Cargo executable")
    args = parser.parse_args()
    try:
        count = check_inputs(ROOT, args.cargo, provision=args.mode == "provision")
    except (
        OSError,
        KeyError,
        ValueError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
    ) as exc:
        print(
            f"Locked Cargo input check failed for {cargo_home(ROOT, os.environ)}. {exc}",
            file=sys.stderr,
        )
        if args.mode == "verify":
            print(
                "For a missing input, run bash scripts/maintain_codex_environment.sh "
                "--cargo-inputs-only from the selected checkout during environment maintenance.",
                file=sys.stderr,
            )
        return 1
    print(f"Verified {count} locked Cargo dependency inputs offline.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
