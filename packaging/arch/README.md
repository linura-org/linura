# Arch packaging and image profile

This directory contains the first Linura platform-profile packaging assets.

- `archiso/` is an overlay staged on top of ArchISO's installed `releng` profile by `tools/image.py`.
- `archiso/packages.linura` contains only Linura additions; it is merged with the base releng package set.
- `hooks/95-linura-update-guard.hook` is installed only when the matching guard binary is staged.

These files are development packaging, not evidence that an installer/image has passed release qualification.

## S21-4 boot quarantine

The overlay includes a deny-only USB profile. Normal boot entries do not
select it. Its kernel parameter affects **all USB devices**, including
keyboards, installation media and recovery disks. It is suitable only for
a dedicated image with independent boot, input and recovery. Never add it
to an existing workstation as a runtime fix.

An image builder selecting the profile must incorporate the complete
`/usr/lib/linura/storage/quarantine.cmdline` into the protected boot entry.
Include `72-linura-storage-guard.rules` in the initramfs and the root
filesystem. The mkinitcpio drop-in requests the early copy. Verify the
resulting image, especially when using a custom mkinitcpio configuration.
The stock ArchISO overlay provides no boot integrity guarantee.

This profile has no allow rule. The kernel prevents USB configuration,
and udev restricts interfaces and raw nodes. A machine using the profile
cannot mount USB media through Linura yet. See [ADR 0056](../../docs/adr/0056-udisks2-storage-authority.md).

Only the isolated virtio qualification snapshot installs the
[consumer policy](../udisks2/90-linura-storage.conf), the
[root-only devtmpfs rule](../udisks2/91-linura-devtmpfs.conf) and two
socket-activated storage observers. The policy blocks raw USB and SCSI
access throughout that guest. Keep it out of ordinary ArchISO boots.
Discard the snapshot to remove the test profile.
