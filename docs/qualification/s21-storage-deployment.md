# S21 disposable storage deployment

This is an opt-in **quarantine challenge** for an independently administered
Arch KVM host. It cannot authorize probe, Mount, Unmount, Eject or PowerOff.
The writable SSH bootstrap stays separate. Neither lane qualifies native
effects. ADR 0049's Level B and C allocation is unchanged.

## Boundary

The trust decision belongs to a Linura qualification operator independent
of the candidate. A lab can supply an isolated KVM machine and persistent,
non-reverting controller state. Linura owns the policy, approved verifier,
image review and evidence verdict. No Lab API or release key is required.
The existing publication proof and qualification envelope bind provenance.
Neither approves this OS or its enforcement policy.

The operator controls the host OS, firmware, VMM, system services,
interpreter and installed verifier. No candidate job, shared runner UID,
guest or production signer may administer them. The host must exclude
untrusted local processes and have enough RAM for the sealed files plus
the 6 GiB guest. Reserve a fresh qualification-only Ed25519 key on a
separate signing machine. An identical checkout generating both a key and
its own approval establishes no trust.

## Provision once

1. Independently review and pin the controller and its two dependencies.
   Install regular root-owned copies of
   [storage_deployment.py](../../qualification/v010/session-security/storage_deployment.py),
   [native_input.py](../../qualification/v010/session-security/native_input.py)
   and [storage-medium.py](../../qualification/v010/shell-runtime/storage-medium.py)
   together in `/usr/lib/linura-s21-qualification`. Use a clean directory,
   without cached bytecode. Never import from the candidate checkout.
2. Install the [controller service](../../qualification/v010/session-security/fixtures/linura-s21-storage-controller.service)
   on that host. Create its dedicated locked system user with no other jobs.
   Keep the service disabled by default. Use root-owned directories
   `/etc/linura-s21-qualification` and `/var/lib/linura-s21-qualification`
   with no group or other writes. Only the latter's existing `epoch` file
   belongs to the service account, mode `0600`. Use a persistent local
   filesystem with working flock and fsync, outside VM and CI snapshots.
3. At initial enrollment only, create `epoch` exclusively with ASCII
   `0`, one space, the lowercase SHA-256 of the single byte `0`, then LF.
   Sync the file and parent. A lost ledger requires independent recovery
   of its high-water mark or retirement of this enrollment and key. Never
   reset it to retry a run. A privileged rollback of the host and ledger
   is outside this profile.
4. Authenticate the public key fingerprint independently. Install one
   line in `/etc/linura-s21-qualification/allowed_signers`, replacing
   `PUBLIC_BASE64` with the public key body. No comment or extra signer.

```text
linura-s21 namespaces="linura-s21-quarantine-kvm-v1" ssh-ed25519 PUBLIC_BASE64
```

## Enroll one image

1. In a separate disposable builder verify the [pinned Arch input](../../tools/qualification_base_image.py)
   and exact source, prepared image, bundle, guarded provider and inherited
   worker identities from the [storage bootstrap](../../qualification/v010/session-security/qualify-s21-storage.py).
   Retain the source marker, storage snapshot marker, staged worker and
   observer binaries, unprivileged graphical account, system and user slice
   denials, bus policy, service units and initramfs rule. Check the
   installed binaries and policy bytes against independent build inputs.
   A candidate-produced digest list alone is insufficient.
2. Build an offline ext4 **filesystem image**, without a partition table.
   The base cloud disk uses a different layout. Copy the provisioned OS
   with numeric owners, capabilities, setgid bits and security metadata.
   Exclude live mounts and remove SSH access, cloud credentials, login
   keys, build sudo grants and writable provisioning inputs. Keep the two
   accounts locked and only the inert provisioner sudo positive control
   for `/usr/bin/true`. Disable network, cloud-init and remote logins.
   Use read-only root and volatile writable runtime directories. Never
   overlay policy, service, executable or source paths. Start the
   [guest witness](../../qualification/v010/session-security/fixtures/linura-s21-storage-witness.service)
   from multi-user.target. Reserve the second virtual UART for this unit
   alone, with no getty, untrusted groups or ACL grants. Require virtio
   block, ext4 and the quarantine rule in the matching mkinitcpio image.
   Inspect the built initramfs, kernel configuration, mount table, early
   services and effective enforcement inputs before approving the image.
3. Place the reviewed files `vmlinuz-linux`, `initramfs-linux.img` and
   `root.ext4` under the state directory as protected regular files.
   On the controller, as the dedicated user, generate the request with
   the next epoch and the approved 40-character commit. The controller
   regenerates these same bytes for launch.

```sh
/usr/bin/python3 -I -S /usr/lib/linura-s21-qualification/storage_deployment.py --manifest "$epoch" "$commit" > deployment
```

4. Away from the controller, compare the request to the independently
   approved commit, epoch, boot arguments and hashes of all three reviewed
   files. Sign the canonical bytes with the offline qualification identity
   using [OpenSSH detached signatures](https://man.openbsd.org/ssh-keygen.1).

```sh
ssh-keygen -Y sign -f "$qualification_identity" -n linura-s21-quarantine-kvm-v1 deployment
```

5. While holding an exclusive flock on the existing epoch inode, install
   `deployment.sig` in the state directory and independently publish
   `/etc/linura-s21-qualification/approval` as one LF-terminated line of
   epoch, commit and lowercase SHA-256 of `deployment`, separated by single
   spaces. Sync updates. Hold this lock for all subsequent key and approval
   changes. Release it and start `linura-s21-storage-controller.service`
   once. Preserve the controller journal with the reviewed input manifest
   and existing qualification evidence. Keep private keys off the host,
   out of workflows and out of artifacts.

## Evidence and limits

The controller measures [sealed memory files](https://man7.org/linux/man-pages/man2/memfd_create.2.html)
and uses [QEMU direct Linux boot](https://www.qemu.org/docs/master/system/linuxboot.html).
It spends the epoch durably before launch. The fixed VM has no network,
seed, writable root, guest agent or automatic reboot. A fresh public
challenge links five bounded guest reports to one run. PID-bound QMP
independently checks acceleration and the sole read-only raw root before
and after the existing same-port replacement challenge. Guest reports
cannot establish trust by themselves. This is launch and disk verification,
without guest memory attestation or proof of continuous runtime confinement.
Any interruption consumes an already spent epoch. Stop the service and
confirm the entire group is gone before a newly approved attempt.

The controller requires independent installation, image approval and a
real KVM run. Development keys, TCG, component tests and successful
writable bootstrap runs cannot satisfy those prerequisites. Even after
enrollment the native provider remains denied. Selective admission,
reference drainage, authenticated dispatch, independent effect oracles
and the recovery matrix require separate engineering and qualification.
