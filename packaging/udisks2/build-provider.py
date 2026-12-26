"""Offline build for the opt-in guarded Arch package. Never install or start it."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import sys
import tempfile


VERSION = "2.11.2"
ARCHIVE = f"udisks-{VERSION}.tar.bz2"
PIN = "18630a8aad806bea0bc626ce97e71e50ec82c742956ac1c834a4275f8f22207b"
MAIN = "8352cd5bccd12820baee99b7c527a718216df441c193d008441b681ce7790550"
GUARDED_MAIN = "e8c63c5da1dac54e911ef8c9059b6ba56a26631c35226af352c836aae5c8425b"
FILESYSTEM = "01a9fd493ab9cce93cd1dce4c3747ed50c7d015235deff779c5605eb689bec41"
GUARDED_FILESYSTEM = "99f6b95a7f4b3a007d2132b7357f4720f927805388dfb66a2816ca11fd6e1cf8"


def guarded_entry(raw: bytes) -> bytes:
    include = b'#include "config.h"'
    call = b"  the_daemon = udisks_daemon_new (connection,"
    if (
        hashlib.sha256(raw).hexdigest() != MAIN
        or raw.count(include) != 1
        or raw.count(call) != 1
    ):
        raise ValueError("unreviewed UDisks2 entry point")
    guarded = raw.replace(
        include,
        b'#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif\n#include "config.h"\n#include "linura-ingress.h"',
    ).replace(
        call,
        b"  if (!ingress_install (connection))\n    _exit (78);\n" + call,
    )
    if hashlib.sha256(guarded).hexdigest() != GUARDED_MAIN:
        raise ValueError("unreviewed UDisks2 integration")
    return guarded


def guarded_filesystem(raw: bytes) -> bytes:
    # Keep upstream's Polkit calls, locking, native error paths and cleanup.
    # The existing Mount and Unmount failures already handle a GError.
    if hashlib.sha256(raw).hexdigest() != FILESYSTEM:
        raise ValueError("unreviewed UDisks2 filesystem handler")
    reject = b"""      g_dbus_method_invocation_return_error_literal (invocation,
        G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, "Storage scope changed");
"""
    edits = (
        (
            b'#include "config.h"',
            b'#ifndef _GNU_SOURCE\n#define _GNU_SOURCE\n#endif\n#include "config.h"\n#include "linura-filesystem.h"',
        ),
        (
            b"  /* Mount it */",
            b"""  if (system_managed || !linura_precheck (invocation, caller_uid) ||
      caller_uid != effective_uid || opt_as_user)
    {
"""
            + reject
            + b"""      goto out;
    }
  /* Mount it */""",
        ),
        (
            b"  /* Calculate filesystem type (guaranteed to be valid UTF-8) */",
            b"""  if (!linura_precheck (invocation, caller_uid))
    {
"""
            + reject
            + b"""      return FALSE;
    }
  /* Calculate filesystem type (guaranteed to be valid UTF-8) */""",
        ),
        (
            b"  /* Create the mount point */",
            b"""  if (!mount_options[0] || mount_options[1] ||
      !linura_read_only_ext4 (udisks_block_get_read_only (block), udisks_block_get_id_type (block)) ||
      !linura_mount_target (*mount_point_to_use, *mpoint_persistent,
                            udisks_block_get_id_type (block), mount_options[0]->fs_type,
                            mount_options[0]->options))
    {
"""
            + reject
            + b"""      free_mount_options (mount_options);
      return FALSE;
    }
  /* Create the mount point */""",
        ),
        (
            b"      if (!bd_fs_mount (device,",
            b"""      g_autofd int linura_pin = -1;
      if (!linura_take_device (invocation, caller_uid, "Mount", device,
                               udisks_block_get_device_number (block), udisks_block_get_size (block),
                               &linura_pin, &error) ||
          !bd_fs_mount (device,""",
        ),
        (
            b"                        (*mount_options_i)->options,",
            b"                        LINURA_EXT4_OPTIONS,",
        ),
        (
            b"      system_managed = TRUE;",
            reject + b"      goto out;",
        ),
        (
            b"  if (caller_uid != 0 && (caller_uid != mounted_by_uid))",
            b"""  {
    g_auto(GStrv) points = udisks_filesystem_dup_mount_points (filesystem);
    if (opt_force || !mount_point || wait_data.old_size != 1 ||
        !linura_read_only_ext4 (udisks_block_get_read_only (block), udisks_block_get_id_type (block)) ||
        !linura_precheck (invocation, caller_uid) ||
        !linura_mounted_by (caller_uid, mounted_by_uid, fstab_mounted, mount_point,
                            (const char *const *) points))
      {
"""
            + reject
            + b"""      goto out;
      }
  }
  if (caller_uid != 0 && (caller_uid != mounted_by_uid))""",
        ),
        (
            b"  gboolean opt_force = FALSE;",
            b"  g_autofd int linura_pin = -1;\n  gboolean opt_force = FALSE;",
        ),
        (
            b"  if (!bd_fs_unmount (mount_point ?",
            b"""  if (!linura_take_device (invocation, caller_uid, "Unmount", udisks_block_get_device (block),
                           udisks_block_get_device_number (block), udisks_block_get_size (block),
                           &linura_pin, &error) ||
      !bd_fs_unmount (mount_point ?""",
        ),
    )
    for anchor, replacement in edits:
        if raw.count(anchor) != 1:
            raise ValueError("ambiguous UDisks2 filesystem hook")
        raw = raw.replace(anchor, replacement)
    if hashlib.sha256(raw).hexdigest() != GUARDED_FILESYSTEM:
        raise ValueError("unreviewed UDisks2 filesystem integration")
    return raw


def prepare(work: Path) -> Path:
    with (work / ARCHIVE).open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != PIN:
            raise ValueError("unexpected native provider archive")
        source.seek(0)
        tree = work / "source"
        tree.mkdir(mode=0o700)
        with tarfile.open(fileobj=source, mode="r:bz2") as release:
            release.extractall(tree, filter="data")
    root = tree / f"udisks-{VERSION}"
    main = root / "src/main.c"
    guarded = guarded_entry(main.read_bytes())
    filesystem = root / "src/udiskslinuxfilesystem.c"
    guarded_methods = guarded_filesystem(filesystem.read_bytes())
    for header in ("linura-ingress.h", "linura-filesystem.h", "storage-fence.h"):
        shutil.copyfile(Path(__file__).with_name(header), main.with_name(header))
    main.write_bytes(guarded)
    filesystem.write_bytes(guarded_methods)
    return root


def build(work: Path) -> None:
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise ValueError("provider build requires an unprivileged builder")
    root = prepare(work)
    env = {
        "PATH": "/usr/bin",
        "LC_ALL": "C",
        "HOME": str(work),
        "TMPDIR": str(work),
        "PYTHONHASHSEED": "0",
        "TZ": "UTC",
        # Latest member timestamp of the pinned upstream release.
        "SOURCE_DATE_EPOCH": "1786028515",
        "CFLAGS": f"-g -O2 -ffile-prefix-map={work.resolve()}=/usr/src/udisks",
    }
    for command in (
        [
            "./configure",
            "--prefix=/usr",
            "--libexecdir=/usr/lib",
            "--sysconfdir=/etc",
            "--localstatedir=/var",
            "--disable-static",
            "--disable-man",
            "--disable-introspection",
            "--disable-gtk-doc",
        ],
        ["make", "-j2", "-C", "udisks", "all"],
        # Upstream embeds this literal for its uninstalled module and
        # configuration lookups. Prefix mapping alone does not rewrite it.
        # Never bake a private builder's writable tmp path into the daemon.
        [
            "make",
            "-j2",
            "-C",
            "src",
            f"abs_top_builddir=/usr/src/udisks/source/udisks-{VERSION}",
            "all-am",
        ],
    ):
        subprocess.run(command, cwd=root, env=env, check=True, timeout=300)
    # Copy the real daemon, never the temporary libtool wrapper.
    binary = root / "src/.libs/udisksd"
    if not binary.read_bytes().startswith(b"\x7fELF"):
        raise ValueError("provider ELF unavailable")
    with (work / "udisksd").open("xb") as output, binary.open("rb") as stream:
        shutil.copyfileobj(stream, output)


def stream() -> None:
    # Only the unprivileged guest build uses this output channel.
    binary = os.dup(1)
    os.dup2(2, 1)
    with (
        os.fdopen(binary, "wb") as target,
        tempfile.TemporaryDirectory(dir="/tmp") as tmp,
    ):
        root = Path(__file__).resolve().parents[2]
        work = Path(tmp)
        shutil.copyfile(root / ARCHIVE, work / ARCHIVE)
        flags = subprocess.check_output(
            ["pkg-config", "--cflags", "--libs", "gio-2.0"], text=True, timeout=10
        ).split()
        # Match the upstream declaration rule without changing how upstream
        # sources are compiled or suppressing their own diagnostics.
        subprocess.run(
            [
                "cc",
                "-std=gnu17",
                "-Werror=declaration-after-statement",
                "-D_GNU_SOURCE",
                "-fsyntax-only",
                "-include",
                str(Path(__file__).with_name("linura-ingress.h")),
                "-x",
                "c",
                "-",
                *flags,
            ],
            input=b"",
            check=True,
            timeout=10,
        )
        test = work / "ingress"
        subprocess.run(
            [
                "cc",
                "-std=gnu17",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Wpedantic",
                "-Wconversion",
                "-Wsign-conversion",
                str(root / "qualification/v010/session-security/storage-ingress.c"),
                *flags,
                "-o",
                str(test),
            ],
            check=True,
            timeout=30,
        )
        subprocess.run([test], check=True, timeout=15)
        build(work)
        with (work / "udisksd").open("rb") as result:
            shutil.copyfileobj(result, target)


if __name__ == "__main__":
    if sys.argv[1:] == ["--guest-stream"]:
        stream()
    elif len(sys.argv) == 1:
        build(Path.cwd())
    else:
        raise SystemExit(2)
