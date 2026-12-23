"""S21 adapter for the development qualification runner."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import tempfile
import time
import tomllib
import uuid

from tools import development_storage as storage
from tools import development_workspace as workspace
from tools import hyprland_display_candidate as candidate
from tools import hyprland_display_source as source
from tools import qualification_base_image as image_cache
from tools.qualification_development import (
    PYTHON,
    SCHEMA,
    Blocked,
    decode_trace,
    identity,
    lock,
    wait,
    write_json,
)

ENVIRONMENT = "arch-hyprland-runtime"
SESSION = Path("qualification/v010/session-security")
VM = Path("qualification/v010/shell-runtime")
BUILDER = VM / "prepare-substrate.sh"
VERIFIER = VM / "verify-substrate.py"
RUNTIME_CONTRACT = Path("contracts/v010-shell-runtime-substrate.toml")
SDK_CONTRACT = Path("contracts/s21-hyprland-build-environment.toml")
RUNTIME = "arch-v010-shell-prepared"
SDK = "s21-hyprland-build"
OBSERVATION_LIMIT = 64 * 1024
NATIVE_BINDINGS = {
    "substrate",
    "bundle",
    "compositor",
    "integration",
    "authority",
    "replacement-authority",
    "executor",
    "observer",
}
NATIVE_TREE = "apps/linura-hyprland-display"
BUILD_TOOLS = (
    "tools/arch_qualification_package_inputs.py",
    "tools/hyprland_display_environment.py",
    "tools/hyprland_display_build.py",
    "tools/hyprland_display_source.py",
    "tools/hyprland_display_candidate.py",
    "tools/qualification_base_image.py",
    "tools/s21_development.py",
)
BUILD_INPUTS = (
    NATIVE_TREE,
    "crates/linura-core/src/display_recovery/fixtures",
    *candidate.INPUTS,
    *BUILD_TOOLS,
)
SUBSTRATE_INPUTS = (
    str(BUILDER),
    str(VERIFIER),
    str(VM / "start-vm.sh"),
    str(SDK_CONTRACT),
    "tools/qualification_base_image.py",
    *BUILD_TOOLS[:2],
)
KERNEL = "kernel-connector"
RELEASE_BINARIES = (
    "linurad",
    "linuractl",
    "linura-firstboot",
    "linura-update-guard",
    "linura-executor-systemd",
    "linura-executor-session",
    "linura-authorityd",
)


def case_names(root: Path) -> list[str]:
    return [
        KERNEL,
        *output(
            root, [*PYTHON, str(SESSION / "qualify-s21-layout.py"), "--list-cases"]
        ).split(),
    ]


def output(root: Path, command: list[str], seconds: int = 20) -> str:
    return subprocess.check_output(
        command, cwd=root, text=True, timeout=seconds
    ).strip()


def require_host() -> None:
    if (
        os.environ.get("GITHUB_ACTIONS") == "true"
        or os.environ.get("LINURA_STORAGE_CLASS", "dedicated") != "dedicated"
    ):
        raise Blocked("S21 development runs require dedicated development storage")
    try:
        info = Path("/dev/kvm").stat()
        if not stat.S_ISCHR(info.st_mode):
            raise OSError("not a character device")
        fd = os.open("/dev/kvm", os.O_RDWR | os.O_CLOEXEC)
        os.close(fd)
    except OSError as error:
        raise Blocked(
            "a host with usable /dev/kvm is required for this case"
        ) from error
    for name in ("qemu-img", "cloud-localds", "ssh", "ssh-keygen", "curl"):
        if shutil.which(name) is None:
            raise Blocked(f"{name} is unavailable")
    qemu = "/usr/bin/qemu-system-x86_64"
    if not os.access(qemu, os.X_OK):
        raise Blocked(f"{qemu} is unavailable")
    try:
        backends = output(Path("/"), [qemu, "-display", "help"], 3)
    except subprocess.SubprocessError as error:
        raise Blocked("could not inspect installed QEMU display backends") from error
    if "dbus" not in backends.splitlines():
        raise Blocked("the installed QEMU requires its D-Bus display backend")


def require_source(root: Path, sha: str) -> None:
    if identity(root) != (sha, False):
        raise Blocked("S21 native diagnostics require a clean exact-source checkout")
    # The pinned builder walks this directory in the filesystem. Git's clean
    # status alone would allow an ignored file into that build.
    if workspace.git(
        root,
        "ls-files",
        "--others",
        "--ignored",
        "--exclude-standard",
        "--",
        NATIVE_TREE,
    ):
        raise Blocked(
            "remove ignored inputs from the native source tree before running"
        )


def source_key(
    root: Path, sha: str, inputs: tuple[str, ...], dependency: str = ""
) -> str:
    tree = workspace.git(root, "ls-tree", "-r", "-z", sha, "--", *inputs)
    names = {record.split("\t", 1)[1] for record in tree.split("\0") if record}
    if not all(
        name in names or any(path.startswith(name + "/") for path in names)
        for name in inputs
    ):
        raise ValueError("the exact-source cache input inventory is incomplete")
    return hashlib.sha256(
        (SCHEMA + "\0" + dependency + "\0" + tree).encode()
    ).hexdigest()


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def regular(path: Path) -> bool:
    info = path.lstat()
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == os.getuid()
        and info.st_nlink == 1
        and stat.S_IMODE(info.st_mode) == 0o400
    )


def cache_namespace(root: Path, run: str) -> tuple[Path, Path, Path]:
    layout = storage.run_layout(root, ENVIRONMENT, run)
    volume = workspace.directory(storage.arguments(run).storage_root)
    base = Path(layout["prerequisite"]["vm-base"]) / "development-qualification"
    build = storage.role_path(layout, "cargo").parents[2] / "development-qualification"
    for path in (base, build):
        storage.private_tree(volume, path)
    return volume, base, build


def verify_substrate(root: Path, directory: Path, name: str, contract: Path) -> str:
    image, manifest = (directory / (name + suffix) for suffix in (".qcow2", ".json"))
    details = json.loads(
        output(root, ["qemu-img", "info", "--output=json", str(image)])
    )
    qcow = details.get("format-specific", {}).get("data", {})
    if (
        details.get("format") != "qcow2"
        or {"backing-filename", "full-backing-filename"} & details.keys()
        or {"data-file", "data-file-raw"} & qcow.keys()
    ):
        raise ValueError("the prepared substrate must be a self-contained QCOW2 image")
    return output(
        root,
        [
            *PYTHON,
            str(VERIFIER),
            str(contract),
            str(BUILDER),
            str(image),
            str(manifest),
        ],
        180,
    )


def checked_substrate(root: Path, directory: Path, name: str, contract: Path) -> str:
    image, manifest = (directory / (name + suffix) for suffix in (".qcow2", ".json"))
    if not directory.exists():
        raise Blocked(
            f"{name} is missing for this recipe; run s21-prepare on this host"
        )
    if not stat.S_ISDIR(directory.lstat().st_mode) or not all(
        regular(path) for path in (image, manifest)
    ):
        raise ValueError("development substrate is not a sealed regular input")
    return verify_substrate(root, directory, name, contract)


def checked_runtime(root: Path, directory: Path) -> str:
    result = checked_substrate(root, directory, RUNTIME, RUNTIME_CONTRACT)
    runtime = candidate.document(directory / (RUNTIME + ".json"), 1024 * 1024)
    sdk = tomllib.loads((root / SDK_CONTRACT).read_text())
    if runtime["base_image"] != {
        "url": sdk["base_image_url"],
        "sha256": sdk["base_image_sha256"],
    }:
        raise ValueError("runtime substrate does not use the digest-pinned Arch input")
    return result


def launch(
    root: Path,
    command: list[str],
    log: Path,
    *,
    seconds: int,
    env: dict[str, str] | None = None,
) -> None:
    with log.open("xb") as stream:
        with subprocess.Popen(
            command,
            cwd=root,
            env=env,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        ) as process:
            code = wait(process, seconds)
    if code != 0:
        raise RuntimeError(f"stage exited {code}; see {log}")


def publish_substrate(
    root: Path,
    volume: Path,
    path: Path,
    name: str,
    vm: Path,
    contract: Path,
) -> None:
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".incoming-") as temp:
        incoming = Path(temp) / "substrate"
        storage.private_tree(volume, incoming, exclusive=True)
        for suffix in (".qcow2", ".json"):
            original = vm / (name + suffix)
            workspace.regular_storage_input(original, volume)
            original.chmod(0o400)
            original.rename(incoming / original.name)
        verify_substrate(root, incoming, name, contract)
        incoming.rename(path)


def prepare(root: Path) -> int:
    require_host()
    sha, _ = identity(root)
    require_source(root, sha)
    run_id = "s21-dev-prep-" + uuid.uuid4().hex[:12]
    with lock(Path("/tmp") / f"linura-s21-development-{os.getuid()}.lock"):
        volume, base, _ = cache_namespace(root, run_id)
        runtime_path = base / source_key(
            root, sha, (*SUBSTRATE_INPUTS, str(RUNTIME_CONTRACT))
        )
        sdk_path = base / source_key(root, sha, SUBSTRATE_INPUTS)
        if not runtime_path.exists():
            env = storage.prepare(root, ENVIRONMENT, run_id, sha)
            vm = Path(env["LINURA_VM_DIR"])
            work = Path(env["LINURA_WORK_DIR"])
            sdk = tomllib.loads((root / SDK_CONTRACT).read_text())
            runtime = tomllib.loads((root / RUNTIME_CONTRACT).read_text())
            pin = runtime["base_image_sha256"]
            if (runtime["base_image_url"], pin) != (
                sdk["base_image_url"],
                sdk["base_image_sha256"],
            ):
                raise ValueError("S21 SDK and runtime base image pins differ")
            image = vm / "arch-base.qcow2"
            image_cache.acquire(
                base.parent / f"arch-{pin}.qcow2",
                image,
                pin,
                image_cache.arch_transport(runtime["base_image_url"], pin),
            )
            launch(
                root,
                [
                    "bash",
                    str(BUILDER),
                    str(RUNTIME_CONTRACT),
                    str(image),
                    str(vm / (RUNTIME + ".qcow2")),
                    str(vm / (RUNTIME + ".json")),
                    str(work / "runtime-builder"),
                ],
                work / "runtime-preparation.log",
                seconds=3600,
                env={
                    **os.environ,
                    **env,
                    "BASE_IMAGE_URL": runtime["base_image_url"],
                    "BASE_IMAGE_SHA256": pin,
                    "VM_ACCELERATION": "kvm",
                    "QUALIFICATION_NIC_MAC": "52:54:00:21:02:58",
                },
            )
            require_source(root, sha)
            publish_substrate(root, volume, runtime_path, RUNTIME, vm, RUNTIME_CONTRACT)
            for name in (
                "arch-base.qcow2",
                "substrate-guest.qcow2",
                "substrate-seed.img",
            ):
                (vm / name).unlink(missing_ok=True)
        runtime_sha = checked_runtime(root, runtime_path)
        if not sdk_path.exists():
            sdk_run = run_id + "-sdk"
            paths = storage.run_layout(root, ENVIRONMENT, sdk_run)
            # The pinned builder atomically reserves its temporary role itself.
            # Keep its invoking log in a separate checked workspace directory.
            driver = base / ("driver-" + sdk_run)
            storage.private_tree(volume, driver, exclusive=True)
            launch(
                root,
                [
                    *PYTHON,
                    "tools/hyprland_display_build.py",
                    "prepare",
                    "--run",
                    sdk_run,
                    "--acceleration",
                    "kvm",
                ],
                driver / "prepare.log",
                seconds=3750,
            )
            require_source(root, sha)
            vm = storage.role_path(paths, "vm")
            publish_substrate(
                root,
                volume,
                sdk_path,
                SDK,
                vm,
                SDK_CONTRACT,
            )
            for name in (
                "arch-base.qcow2",
                "substrate-guest.qcow2",
                "substrate-seed.img",
            ):
                (vm / name).unlink(missing_ok=True)
        sdk_sha = checked_substrate(root, sdk_path, SDK, SDK_CONTRACT)
    print(
        json.dumps(
            {
                "schema": SCHEMA,
                "qualification_evidence": False,
                "runtime_sha256": runtime_sha,
                "sdk_sha256": sdk_sha,
            },
            indent=2,
        )
    )
    return 0


def verify_cached_candidate(
    root: Path, cache: Path, key: str, sdk_sha: str, native_write_faults: bool = False
) -> tuple[str, dict]:
    origin = candidate.document(cache / "origin.json", 4096)
    if set(origin) != {"source_sha", "key", "sdk_sha256", "manifest_sha256"} or (
        origin["key"] != key or origin["sdk_sha256"] != sdk_sha
    ):
        raise ValueError("development compositor cache provenance differs")
    sha = origin["source_sha"]
    if (
        not isinstance(sha, str)
        or workspace.git(
            root, "rev-parse", "--verify", "--end-of-options", sha + "^{commit}"
        )
        != sha
        or compositor_key(root, sha, sdk_sha, native_write_faults) != key
    ):
        raise ValueError(
            "development compositor cache origin is outside the build inputs"
        )
    path = cache / "candidate"
    for name in (*candidate.FILES, candidate.MANIFEST):
        if not regular(path / name):
            raise ValueError("development compositor candidate is not sealed")
    if (
        not regular(cache / "origin.json")
        or digest(path / candidate.MANIFEST) != origin["manifest_sha256"]
    ):
        raise ValueError("development compositor candidate metadata changed")
    result = candidate.verify(root, path, sha)
    if result["native_write_faults"] is not native_write_faults:
        raise ValueError("development compositor cache has another fault build mode")
    prepared = candidate.document(path / "prepared-substrate.json", 1024 * 1024)
    if prepared["prepared_image_sha256"] != sdk_sha:
        raise ValueError("development compositor was built with a different SDK")
    return sha, result


def compositor_key(
    root: Path, sha: str, sdk_sha: str, native_write_faults: bool
) -> str:
    dependency = sdk_sha + "\0native-write-faults" if native_write_faults else sdk_sha
    return source_key(root, sha, BUILD_INPUTS, dependency)


def source_archive(root: Path, cache: Path, log: Path) -> Path:
    pin = tomllib.loads((root / source.PIN).read_text())
    backend = pin["aquamarine"]
    pair = hashlib.sha256(
        (pin["source_sha256"] + "\0" + backend["source_sha256"]).encode("ascii")
    ).hexdigest()
    directory = cache / ("sources-" + pair)
    storage.private_tree(cache, directory)
    archive = directory / "hyprland-source.tar.gz"
    checked_source(root, archive, pin, log / "source-download.log")
    checked_source(
        root, directory / "aquamarine.tar.gz", backend, log / "aquamarine-download.log"
    )
    return archive


def checked_source(root: Path, selected: Path, pin: dict, log: Path) -> None:
    if not selected.exists():
        if selected.is_symlink():
            raise ValueError("compositor archive has a substituted path")
        with tempfile.TemporaryDirectory(
            dir=selected.parent, prefix=".archive-"
        ) as temp:
            incoming = Path(temp) / selected.name
            launch(
                root,
                [
                    "curl",
                    "--disable",
                    "--fail",
                    "--location",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--tlsv1.2",
                    "--max-time",
                    "900",
                    "--retry",
                    "2",
                    "--max-filesize",
                    str(source.MAX_ARCHIVE),
                    "--output",
                    str(incoming),
                    pin["source_url"],
                ],
                log,
                seconds=1200,
            )
            candidate.regular(incoming, source.MAX_ARCHIVE)
            if digest(incoming) != pin["source_sha256"]:
                raise ValueError("compositor archive differs from its source pin")
            incoming.chmod(0o400)
            incoming.rename(selected)
    candidate.regular(selected, source.MAX_ARCHIVE)
    if not regular(selected) or digest(selected) != pin["source_sha256"]:
        raise ValueError("cached compositor archive differs from its source pin")


def stage_candidate(
    root: Path,
    sha: str,
    run_id: str,
    env: dict[str, str],
    base: Path,
    build: Path,
    work: Path,
    log: Path,
    native_write_faults: bool = False,
) -> tuple[dict, dict]:
    sdk_path = base / source_key(root, sha, SUBSTRATE_INPUTS)
    sdk_sha = checked_substrate(root, sdk_path, SDK, SDK_CONTRACT)
    key = compositor_key(root, sha, sdk_sha, native_write_faults)
    cache = build / key
    hit = cache.exists()
    if not hit:
        archive = source_archive(root, build, log)
        vm = Path(env["LINURA_VM_DIR"])
        image = vm / (SDK + ".qcow2")
        manifest = vm / (SDK + ".json")
        for path in (image, manifest):
            subprocess.run(
                ["cp", "--reflink=auto", "--", str(sdk_path / path.name), str(path)],
                cwd=root,
                check=True,
                timeout=180,
            )
        build_run = run_id + "-compile"
        launch(
            root,
            [
                *PYTHON,
                "tools/hyprland_display_build.py",
                "build",
                "--archive",
                str(archive),
                "--prepared-image",
                str(image),
                "--prepared-manifest",
                str(manifest),
                "--run",
                build_run,
                "--acceleration",
                "kvm",
                "--memory-mib",
                "4096",
                "--jobs",
                "2",
                *(["--native-write-faults"] if native_write_faults else []),
            ],
            log / "compositor-build.log",
            seconds=15000,
        )
        require_source(root, sha)
        build_layout = storage.run_layout(root, ENVIRONMENT, build_run)
        path = storage.role_path(build_layout, "temporary") / (
            "candidate-native-write-faults" if native_write_faults else "candidate"
        )
        candidate.verify(root, path, sha)
        with tempfile.TemporaryDirectory(dir=build, prefix=".incoming-") as temp:
            incoming = Path(temp) / "entry"
            incoming.mkdir(mode=0o700)
            path.rename(incoming / "candidate")
            for name in (*candidate.FILES, candidate.MANIFEST):
                (incoming / "candidate" / name).chmod(0o400)
            origin = incoming / "origin.json"
            write_json(
                origin,
                {
                    "source_sha": sha,
                    "key": key,
                    "sdk_sha256": sdk_sha,
                    "manifest_sha256": digest(
                        incoming / "candidate" / candidate.MANIFEST
                    ),
                },
            )
            origin.chmod(0o400)
            verify_cached_candidate(root, incoming, key, sdk_sha, native_write_faults)
            incoming.rename(cache)
        guest = storage.role_path(build_layout, "vm")
        for path in (
            guest / "build-guest.qcow2",
            guest / "build-seed.img",
            image,
            manifest,
        ):
            path.unlink(missing_ok=True)
    origin_sha, metadata = verify_cached_candidate(
        root, cache, key, sdk_sha, native_write_faults
    )
    staged = work / "candidate"
    staged.mkdir(mode=0o700)
    for name in candidate.FILES:
        shutil.copyfile(cache / "candidate" / name, staged / name)
    # A new diagnostic binding is allowed only after the original is verified
    # and both commits resolve to the same full build-input key.
    write_json(
        staged / candidate.MANIFEST, metadata | candidate.source_binding(root, sha)
    )
    result = candidate.verify(root, staged, sha)
    return result, {
        "key": key,
        "origin_sha": origin_sha,
        "sdk_sha256": sdk_sha,
        "cache_hit": hit,
    }


def cargo_invalidation(
    root: Path,
    previous: str,
    current: str,
    packages: dict[Path, str],
) -> list[str] | None:
    """Return packages that changed, or request a clean cache for shared inputs."""
    changed = workspace.git(
        root,
        "diff",
        "--name-only",
        "--no-renames",
        "-z",
        previous,
        current,
        "--",
    )
    names = set()
    for path in filter(None, changed.split("\0")):
        package = next(
            (
                name
                for directory, name in packages.items()
                if Path(path).is_relative_to(directory)
            ),
            None,
        )
        if package is None:
            return None
        names.add(package)
    return sorted(names)


def invalidate_cargo(
    root: Path,
    sha: str,
    target: Path,
    env: dict[str, str],
    log: Path,
) -> tuple[Path, dict]:
    # Cargo tracks dependencies between packages. Explicitly invalidate changed
    # package content so branch switches or restored mtimes cannot retain an old
    # crate. Unknown build inputs take the conservative full-cache path.
    version = output(root, ["rustc", "-vV"])
    compiler = output(root, ["gcc", "--version"])
    selected = tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"][
        "channel"
    ]
    if f"release: {selected}" not in version.splitlines():
        raise Blocked(
            "the native diagnostic requires the repository-pinned Rust toolchain"
        )
    toolchain = hashlib.sha256((version + "\0" + compiler).encode()).hexdigest()
    receipt = target / "development-build.json"
    current = {"source_sha": sha, "toolchain_sha256": toolchain}
    old = candidate.document(receipt, 4096) if receipt.exists() else None
    if old == current:
        return receipt, current
    # Invalidate the previous success before touching its cached outputs.
    receipt.unlink(missing_ok=True)
    if not any(target.iterdir()):
        return receipt, current
    changed = None
    if old is not None and old.get("toolchain_sha256") == toolchain:
        previous = old.get("source_sha")
        if not isinstance(previous, str) or not re.fullmatch(r"[a-f0-9]{40}", previous):
            raise ValueError("the Rust cache receipt has an invalid source identity")
        metadata = json.loads(
            output(
                root,
                [
                    "cargo",
                    "metadata",
                    "--locked",
                    "--offline",
                    "--no-deps",
                    "--format-version",
                    "1",
                ],
                60,
            )
        )
        packages = {
            Path(row["manifest_path"]).parent.relative_to(root): row["name"]
            for row in metadata["packages"]
            if Path(row["manifest_path"]).parent.is_relative_to(root)
        }
        changed = cargo_invalidation(root, previous, sha, packages)
    if changed != []:
        selection = (
            [] if changed is None else [arg for name in changed for arg in ("-p", name)]
        )
        launch(
            root,
            [
                "cargo",
                "clean",
                "--locked",
                "--offline",
                "--target-dir",
                str(target),
                *selection,
            ],
            log / "cargo-invalidation.log",
            seconds=180,
            env=env,
        )
    return receipt, current


def build_bundle(
    root: Path,
    sha: str,
    work: Path,
    bundle: Path,
    target: Path,
    metadata: dict,
    log: Path,
) -> dict[str, str]:
    release, authority = work / "release", work / "authority"
    for directory in (release, authority):
        directory.mkdir(mode=0o700)
    epoch = workspace.git(root, "show", "-s", "--format=%ct", sha)
    env = {
        **os.environ,
        "SOURCE_DATE_EPOCH": epoch,
        "CARGO_INCREMENTAL": "0",
        "TZ": "UTC",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "CARGO_ENCODED_RUSTFLAGS": f"--remap-path-prefix={root}=/workspace",
        "RUSTC_WRAPPER": "",
        "RUSTC_WORKSPACE_WRAPPER": "",
        "RUSTUP_AUTO_INSTALL": "0",
    }
    receipt, cargo_source = invalidate_cargo(root, sha, target, env, log)
    cargo = [
        "cargo",
        "build",
        "--locked",
        "--offline",
        "--release",
        "--target",
        "x86_64-unknown-linux-gnu",
        "--target-dir",
        str(target),
    ]
    packages = [arg for name in RELEASE_BINARIES for arg in ("-p", name)]
    launch(root, [*cargo, *packages], log / "release.log", seconds=1800, env=env)
    outputs = target / "x86_64-unknown-linux-gnu/release"
    for name in RELEASE_BINARIES:
        shutil.copyfile(outputs / name, release / name)
        (release / name).chmod(0o755)
    launch(
        root,
        [*cargo, "-p", "linura-authorityd", "--features", "s21-display-qualification"],
        log / "authority.log",
        seconds=1800,
        env={**env, "LINURA_S21_QUALIFICATION_SOURCE_SHA": sha},
    )
    qualified = authority / "linura-authorityd"
    shutil.copyfile(outputs / qualified.name, qualified)
    qualified.chmod(0o755)
    authority_sha = digest(qualified)
    (authority / "binding.txt").write_text(
        f"LNS21QA:1\nsource_sha={sha}\nauthority_sha256={authority_sha}\n"
    )
    launch(
        root,
        [
            "cargo",
            "rustc",
            *cargo[2:],
            "-p",
            "linura-authorityd",
            "--features",
            "s21-display-qualification",
            "--bin",
            "linura-authorityd",
            "--",
            "-C",
            "debuginfo=line-tables-only",
        ],
        log / "replacement-authority.log",
        seconds=1800,
        env={**env, "LINURA_S21_QUALIFICATION_SOURCE_SHA": sha},
    )
    replacement = authority / "replacement-authorityd"
    shutil.copyfile(outputs / qualified.name, replacement)
    replacement.chmod(0o755)
    replacement_sha = digest(replacement)
    if authority_sha == replacement_sha:
        raise Blocked("S21 executable replacement must change the pinned build digest")
    observer = authority / "stock-loopback"
    launch(
        root,
        [
            "gcc",
            "-std=c17",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-fstack-protector-strong",
            "-D_FORTIFY_SOURCE=3",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,now",
            "crates/linura-linux-session/native/stock_loopback.c",
            "-lcrypto",
            "-o",
            str(observer),
        ],
        log / "stock-loopback.log",
        seconds=60,
    )
    observer.chmod(0o700)
    observer_sha = digest(observer)
    (authority / "stock-loopback.txt").write_text(
        f"LNS21LO:1\nsource_sha={sha}\nobserver_sha256={observer_sha}\n"
    )
    require_source(root, sha)
    receipt.unlink(missing_ok=True)
    write_json(receipt, cargo_source)
    subprocess.run(
        [
            "git",
            "-c",
            "core.fsmonitor=false",
            "archive",
            "--format=tar",
            "--prefix=source/",
            "--output",
            str(bundle),
            sha,
        ],
        cwd=root,
        check=True,
        timeout=60,
    )
    subprocess.run(
        [
            "tar",
            "--append",
            "--sort=name",
            "--format=posix",
            "--file",
            str(bundle),
            "-C",
            str(work),
            "candidate",
            "release",
            "authority",
        ],
        cwd=root,
        check=True,
        timeout=90,
    )
    return {
        "authority": authority_sha,
        "replacement-authority": replacement_sha,
        "observer": observer_sha,
        "compositor": metadata["files"]["Hyprland"]["sha256"],
        "integration": metadata["integration_source_digest"],
        "executor": digest(release / "linura-executor-session"),
        "bundle": digest(bundle),
    }


def verify_kernel(root: Path, report: Path, sha: str, substrate: str) -> list[str]:
    item = candidate.document(report, OBSERVATION_LIMIT)
    keys = {
        "case",
        "claim",
        "source_sha",
        "boot_id",
        "snapshots",
        "restored_scanout",
        "prepared_substrate_sha256",
    }
    if (
        set(item) != keys
        or item["case"] != "kernel-secondary-hotplug"
        or item["claim"] != "kernel-connector-connection-only"
        or item["source_sha"] != sha
        or item["prepared_substrate_sha256"] != substrate
        or not isinstance(item["snapshots"], list)
        or len(item["snapshots"]) != 3
    ):
        raise ValueError("invalid native kernel report identity or inventory")
    drm = runpy.run_path(str(root / SESSION / "s21_drm_connectors.py"))
    boot = item["boot_id"]
    drm["verify_hotplug"](*item["snapshots"], source_sha=sha, boot_id=boot)
    scanout = item["restored_scanout"]
    drm["verify_scanout"](scanout, sha, boot)
    restored = item["snapshots"][-1]
    if (
        scanout["drm_device"] != restored["drm_device"]
        or scanout["connectors"] != restored["connectors"]
        or scanout["uevent_sequence"] < restored["uevent_sequence"]
        or any(
            scanout[clock] <= restored[clock]
            for clock in ("sampled_unix_ns", "sampled_boot_ns")
        )
    ):
        raise ValueError(
            "native kernel restored scanout does not match the connector scope"
        )
    return [boot]


def verify_case(
    root: Path,
    case: str,
    sha: str,
    bindings: dict[str, str],
    report: Path,
) -> list[str]:
    expected = {"substrate"} if case == KERNEL else NATIVE_BINDINGS
    if set(bindings) != expected or any(
        not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value)
        for value in bindings.values()
    ):
        raise ValueError("native observations require complete digest bindings")
    if case == KERNEL:
        return verify_kernel(root, report, sha, bindings["substrate"])
    flags = [
        value
        for name, binding in bindings.items()
        for value in (f"--{name}-sha256", binding)
    ]
    result = json.loads(
        output(
            root,
            [
                *PYTHON,
                str(SESSION / "verify-s21-layout-observations.py"),
                "--observations",
                str(report.parent),
                "--source-sha",
                sha,
                "--diagnostic-case",
                case,
                *flags,
            ],
            30,
        )
    )
    return result["diagnostic_case"][case]["boot_ids"]


def replay_observation(root: Path, retained: Path) -> int:
    record = candidate.document(retained.absolute(), 4 * OBSERVATION_LIMIT)
    if (
        set(record)
        != {
            "schema",
            "qualification_evidence",
            "case",
            "source_sha",
            "bindings",
            "observation_sha256",
            "observation_json",
        }
        or record["schema"] != SCHEMA
        or record["qualification_evidence"] is not False
    ):
        raise ValueError("the file is outside the development observation schema")
    case = record["case"]
    if not isinstance(case, str) or case not in case_names(root):
        raise ValueError(
            "the replay case is outside the canonical diagnostic inventory"
        )
    sha = record["source_sha"]
    require_source(root, sha)
    raw = record["observation_json"]
    if not isinstance(raw, str) or not isinstance(record["bindings"], dict):
        raise ValueError("invalid development observation or bindings")
    data = raw.encode()
    if (
        not 0 < len(data) <= OBSERVATION_LIMIT
        or hashlib.sha256(data).hexdigest() != record["observation_sha256"]
    ):
        raise ValueError("retained development observation differs from its digest")
    with tempfile.TemporaryDirectory(prefix="linura-s21-replay-") as temp:
        report = Path(temp) / (case + ".json")
        report.write_bytes(data)
        try:
            boots = verify_case(root, case, sha, record["bindings"], report)
        except (KeyError, TypeError) as error:
            raise ValueError(
                "retained development observation schema differs"
            ) from error
    print(
        json.dumps(
            {
                "schema": SCHEMA,
                "qualification_evidence": False,
                "case": case,
                "source_sha": sha,
                "boot_ids_replayed": boots,
            },
            indent=2,
        )
    )
    return 0


def run_attempt(
    root: Path,
    sha: str,
    case: str,
    env: dict[str, str],
    attempt: Path,
    bindings: dict[str, str],
    boots: set[str],
) -> dict:
    require_source(root, sha)
    attempt.mkdir(mode=0o700)
    progress = attempt / "progress.log"
    started = time.monotonic()
    status, reason, observed_boots = "passed", None, []
    # Observations exist only in the private verifier input directory. Retained
    # diagnostics have our own claim and cannot become canonical case inputs.
    with tempfile.TemporaryDirectory(dir=attempt, prefix="observations-") as temp:
        report = Path(temp) / (case + ".json")
        with report.open("xb") as raw, progress.open("xb") as trace:
            with subprocess.Popen(
                ["bash", str(SESSION / "qualify-s21-drm.sh"), case],
                cwd=root,
                env=env,
                stdout=raw,
                stderr=subprocess.PIPE,
                start_new_session=True,
            ) as guest:
                assert guest.stderr is not None
                with subprocess.Popen(
                    [*PYTHON, str(SESSION / "filter-s21-progress.py")],
                    cwd=root,
                    stdin=guest.stderr,
                    stdout=trace,
                    start_new_session=True,
                ) as progress_filter:
                    guest.stderr.close()
                    code = wait(guest, 600 if case == KERNEL else 1600)
                    filter_code = wait(progress_filter, 5)
        try:
            if code or filter_code:
                raise RuntimeError(
                    f"native runner exited {code}; trace filter exited {filter_code}"
                )
            require_source(root, sha)
            observed_boots = verify_case(root, case, sha, bindings, report)
            if not observed_boots or not boots.isdisjoint(observed_boots):
                raise ValueError("native repetitions require independent guest boots")
            observation = candidate.read_bounded(report, OBSERVATION_LIMIT)
            write_json(
                attempt / "observation-replay.json",
                {
                    "schema": SCHEMA,
                    "qualification_evidence": False,
                    "case": case,
                    "source_sha": sha,
                    "bindings": bindings,
                    "observation_sha256": hashlib.sha256(observation).hexdigest(),
                    "observation_json": observation.decode("utf-8"),
                },
            )
            boots.update(observed_boots)
        except (
            ValueError,
            RuntimeError,
            KeyError,
            TypeError,
            subprocess.SubprocessError,
        ) as error:
            status, reason = "failed", str(error)
    trace = decode_trace(progress.read_text().splitlines())
    write_json(attempt / "trace.json", trace)
    return {
        "status": status,
        "reason": reason,
        "boot_ids": observed_boots,
        "bindings": bindings,
        "ordinary_completion_observed": {
            "message": "S21 ordinary completion correlated with independent scanout"
        }
        in trace["events"],
        "elapsed_ms": round((time.monotonic() - started) * 1000),
    }


def run(root: Path, case: str, repetitions: int) -> int:
    if case not in case_names(root):
        raise ValueError("select a canonical S21 case using s21 --list")
    require_host()
    sha, _ = identity(root)
    require_source(root, sha)
    run_id = "s21-dev-" + uuid.uuid4().hex[:12]
    with lock(Path("/tmp") / f"linura-s21-development-{os.getuid()}.lock"):
        env = storage.prepare(root, ENVIRONMENT, run_id, sha)
        volume, base, build = cache_namespace(root, run_id)
        work = Path(env["LINURA_WORK_DIR"])
        log = work / "development"
        log.mkdir(mode=0o700)
        print(f"S21 development diagnostics: {log}", flush=True)
        started = time.monotonic()
        runtime = base / source_key(
            root, sha, (*SUBSTRATE_INPUTS, str(RUNTIME_CONTRACT))
        )
        env = {
            **os.environ,
            **env,
            "SOURCE_SHA": sha,
            "PREPARED_IMAGE": str(runtime / (RUNTIME + ".qcow2")),
            "LINURA_VM_BASE_DIR": str(runtime),
            "LINURA_S21_DEVELOPMENT_COW": "1",
            "QUALIFICATION_NIC_MAC": "52:54:00:21:02:58",
        }
        bindings = {}
        compositor = None
        bundle = work / "s21-layout-bundle.tar"
        attempts = []
        boots: set[str] = set()
        result, reason = 0, None
        setup_ms = None
        try:
            substrate_sha = checked_runtime(root, runtime)
            env["PREPARED_IMAGE_SHA256"] = substrate_sha
            bindings["substrate"] = substrate_sha
            if case != KERNEL:
                target = build / "cargo"
                storage.private_tree(volume, target)
                with tempfile.TemporaryDirectory(dir=work, prefix="build-") as temp:
                    staging = Path(temp)
                    metadata, compositor = stage_candidate(
                        root,
                        sha,
                        run_id,
                        env,
                        base,
                        build,
                        staging,
                        log,
                        native_write_faults=case.startswith("native-write-interrupt-"),
                    )
                    bindings |= build_bundle(
                        root, sha, staging, bundle, target, metadata, log
                    )
                env["S21_STAGE_BUNDLE"] = str(bundle)
            setup_ms = round((time.monotonic() - started) * 1000)
            for attempt in range(1, repetitions + 1):
                attempts.append(
                    run_attempt(
                        root, sha, case, env, log / f"boot-{attempt}", bindings, boots
                    )
                )
            if any(row["status"] == "failed" for row in attempts):
                result = 1
        except Blocked as error:
            result, reason = 2, str(error)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
            result, reason = 1, str(error)
        finally:
            bundle.unlink(missing_ok=True)
        report = {
            "schema": SCHEMA,
            "qualification_evidence": False,
            "source_sha": sha,
            "layer": "native",
            "case": case,
            "compositor": compositor,
            "reason": reason,
            "status": ("passed", "failed", "blocked")[result],
            "setup_ms": setup_ms,
            "elapsed_ms": round((time.monotonic() - started) * 1000),
            "attempts": attempts
            + [{"status": "unexecuted"}] * (repetitions - len(attempts)),
        }
        write_json(log / "report.json", report)
        print(json.dumps(report, indent=2))
    return result
