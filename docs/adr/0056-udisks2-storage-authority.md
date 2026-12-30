# ADR 0056: S21-4 UDisks2 storage authority binds the actual subject, physical device and verified effect

- **Status:** Proposed
- **Date:** 2026-10-28
- **Scope:** v0.10 S21-4, PR #261, `arch-hyprland-v1`
- **Refines:** ADR 0012 (canonical lifecycle), ADR 0019/0020 (durable authority), ADR 0024 (recovery), ADR 0031/0032 (single authority and risk), ADR 0042 (session security), ADR 0045 (S21 device authority), and ADR 0053 (original user-session execution)
- **Activation:** None. USB admission and the four UDisks2 methods remain disabled until separately qualified.

## Context

UDisks2 exposes different authorities over a physical drive, its logical units and partitions, individual filesystems, and mounting namespaces. A D-Bus object path, `/dev/sdX` name, label, filesystem UUID, device number or returned success string alone does not establish the identity of the actual medium, its original mount owner, data safety, or successful physical removal. Hotplug, PID reuse, bus owner replacement, changed mount namespaces, bind mounts and shared USB enclosures can invalidate a superficially valid snapshot.

The original user's operating-system permission is distinct from Linura Control's policy decision. A root-managed authority service cannot infer the original user's entitlement from **its own** Polkit/UDisks2 privileges. PR #260 established the protected original-session worker in ADR 0053. Storage reuses its authenticated channel for inspection and a distinct, gated single-use dispatch exchange. This ADR specifies storage-specific consequences. The S17/ADR 0045 managed Control authority, single-use durable dispatch and no-blind-replay recovery remain mandatory. Neither the source tree's read-only observer nor this ADR is a running executor.

## Decision: separate managed admission and four UDisks2 effects

Every operation is a separately registered, typed `ManagedExternalEffect` after qualification. The design-time identifiers and risk floors are immutable to UI, provider, agent and caller; the corresponding S21 design TOML remains inactive.

| Operation | Native method | Minimum risk | Distinct consequence | Independent completion evidence |
| --- | --- | --- | --- | --- |
| `operation:storage.device.admit` | Confined USB probe | `SecuritySensitive` | Configures one device and exposes untrusted bytes to a kernel driver | Independent binding of the same quarantined insertion to one confined drive with a fresh filesystem inventory |
| `operation:storage.filesystem.mount` | `Filesystem.Mount` | `SecuritySensitive` | Exposes untrusted filesystem content and can activate filesystem helpers | Exact approved filesystem mounted at a provider-qualified path in the relevant verified namespace; no unexpected changes |
| `operation:storage.filesystem.unmount` | `Filesystem.Unmount` | `Destructive` | Can interrupt active readers/writers and risk unsaved data | Exact filesystem has no relevant remaining mounts/references; no forced or lazy unmount |
| `operation:storage.drive.eject` | `Drive.Eject` | `Destructive` | Mechanically releases a medium; can affect all partitions or siblings | Positive, hardware-qualified ejection evidence for the exact selected medium, not just D-Bus success or disappearance |
| `operation:storage.drive.power-off` | `Drive.PowerOff` | `Destructive` | Removes power to a drive/enclosure; in-flight writes may be lost | Positive, independently qualified controller/physical power-off evidence for the full affected group |

`Destructive` is an approval *floor*, not a claim that every ordinary unmount destroys data. Operations are never interchangeable. Unmount does not authorize eject or power-off; eject never implies power-off; power-off never proves eject. A user-facing "safely remove" workflow must represent a sequence of separately validated and authorized operations, stop on any blocked or indeterminate step, and not silently broaden the approved scope.

An unsupported mechanism or missing physical success oracle is reported as unsupported/indeterminate. No success is manufactured by lowering a risk class or substituting another method.

## 1. Original Polkit subject and process authority

1. **Authenticate the transport first.** Authority1 authenticates the actual local bus sender and binds its unique bus name, kernel-attested UID/PID and protected caller-process lifetime to a canonical non-root principal, kernel boot, exact logind session epoch and seat. Actor metadata, input strings, PID and session names supplied by a client are never security credentials.
2. **Prove the real worker.** A separately supervised, protected user-session worker makes the final UDisks2 call on **its own** authenticated system-bus connection. Its actual UID, process generation, bus identity, logind `GetSessionByPID` result, current local/active user session and seat must agree with Control's original subject. The supervisor must protect immutable executable identity, IPC, invocation and one-use handoff against same-UID impersonation, socket/PID reuse, injection and restart substitution. A logind PID lookup is necessary but not sufficient.
3. **Bind provider names.** Validate the canonical system bus, the root-owned UDisks2 sender and the supervised Polkit service account, process and unique sender and the exact UDisks2 object. Owner rotation invalidates previous observations and permissions. Check ownership again at dispatch/verification, not just at discovery.
4. **Use the actual Polkit subject.** `CheckAuthorization` against `system-bus-name` must name the true final user-session sender, never a root broker or Control's own connection. An advisory, non-interactive Polkit result cannot be a durable grant or a `DispatchPermit`. An interactive challenge, if supported, needs independent protected authentication tied to the exact plan; the native provider always makes its own final authorization decision.
5. **Respect contextual policy.** The applicable native UDisks2/Polkit action depends on the installed provider/policy, mount owner, seat, system/internal classification and device context. Hard-coded base `filesystem-mount`, `eject-media` and `power-off-drive` observations cannot represent every UDisks2 action variant. There is **no universal generic unmount action**. `filesystem-unmount-others` is not a blanket authority to unmount the user's own or any other filesystem. Prove actual mount ownership and qualify per-method native authorization without inventing an action ID.

Neither a root-origin `Can*` result nor prior session approval may elevate a user's current entitlement. If a genuinely original-subject D-Bus route cannot be authenticated end-to-end, the operation remains disabled; no root, `udisksctl`, shell or unrestricted D-Bus fallback.

### Provider-side enforcement in the dedicated profile

The worker's secure-entry group stays powerless. Neither UID membership
nor a Polkit rule can distinguish a second client calling a method for
which UDisks2 does not ask Polkit. Enforce the caller at the receiving
connection before delivery to any UDisks object. Build the filter into
the pinned daemon before constructing it. In [UDisks2 2.11.2](https://github.com/storaged-project/udisks/blob/udisks-2.11.2/src/udisksdaemon.c)
optional modules load in an idle callback. A module cannot guarantee
coverage before export. Do not inject a preload library or forward the
method from a more privileged process.

Control connects to one private sequenced-packet listener of the verified
daemon during the existing worker reservation. Queue the comparison and
both original cutoffs just before releasing the worker. The filter
consumes that connection for at most one incoming method, without
waiting for a reply on the GDBus I/O thread.
Compare the broker GUID, unique recipient and sender, exact path,
interface and member. The only supported option forbids interaction.
The comparison digest is public correlation data. The kernel-authenticated
peers, live process checks and current reservation carry the trust.
The v2 endpoint requires a second, direct check. After spending the
release and rechecking the target, the worker listens under an abstract
socket name derived from this attempt's receipt. Control derives the name
independently. The provider connects without blocking and computes the
expected call binding from the actual listener UID and PID. Require the
same binding as Control obtained from the authenticated worker and bus.
Pin the listening process and check both pidfds through the exchange.
Return the original GDBus message unchanged only after sending the same
binding to both parties and rechecking both clocks. The worker must
match the provider's kernel credentials on that connection and packet
against the pinned service PID before acknowledging the native reply.
Control separately requires both acknowledgements. The native method and its contextual
Polkit decision still run as usual. Mismatch, replacement, connection
loss and timeout never reopen the reservation.

A filter decision precedes queued handler work. For a filesystem call,
retain both process descriptors, the worker UID and the original cutoffs
on that exact incoming message. Recheck after queueing and after Mount
authorization. Consume the attachment once at the native call. Copies
cannot inherit it. Limit this candidate to one dynamic ext4 driver and
the reviewed option set. Reject alternate users, fstab routes, forced
Unmount and any attempt to unmount without a unique matching native
owner and path. Keep the original Polkit check inside UDisks2.

This candidate also blocks ordinary inventory. Retain the outer guest
bus denial until independently authenticated observation, isolation
and positive native invocation are qualified together. Integrators
must maintain and authenticate the exact guarded provider build.
An unmodified provider, module loading alone or a version string
cannot satisfy the enforcement requirement.

## 2. Device, drive and filesystem identity

Build a bounded *complete* UDisks2 `Drive`/`Block`/`Partition`/`Filesystem` graph joined with independently attested kernel and sysfs facts. Record separately:

- **Physical drive:** kernel boot and insertion generation, USB port/enclosure ancestry, UDisks2 unique owner and instance, physical media generation and complete physical sibling/power group.
- **Block/partition:** kernel major/minor `dev_t`, `/sys/dev/block` canonical ancestry, supported `diskseq`, correct parent disk, partition table/number and complete children; resolve device-mapper/RAID/encryption/holder/slave relationships.
- **Filesystem and mounts:** exact block lineage, native filesystem instance, mount ownership and mount IDs, mount root, bind/propagation relationships and the relevant namespace(s).
- **Temporal identity:** source owner, boot, authenticated user/session/seat, medium instance, topology generation and bounded freshness from planning through execution and a *newer* verification sample.

A serial, symlink, filesystem label, object path, device number, provider flag or synthesized sequence is a correlation only and never identity proof by itself. Refuse ambiguous, duplicate, missing, recycled, substituted or incomplete objects and all unsupported topology changes. Deny host root, boot, EFI, swap, mounted system disks, unknown/internal disks, loopback-backed/system paths, active dm/RAID/crypto, unavailable holders and any unproven shared physical lineage. The current read-only native/kernel sources provide preliminary evidence, **not** a trusted dispatch-time generation lease.

For the selected group, compare UDisks byte extents and write protection
with sysfs before deriving a generation. Reject overlapping, unaligned,
out-of-disk and unsupported partitions. Hold the original kernel device
and disk sequence attributes between reads. Reopening a reused path alone
cannot establish that the same device survived.

## 3. Mount namespaces and busy state

`/proc/self/mountinfo` describes the observer's mount namespace, **not** necessarily the user's, a container's, an application worker's or all namespaces holding mounts. A match with UDisks2 in that namespace is a contradiction check, not proof of system-wide unmount or flush safety.

Before mutation, independently bind the intended final caller's namespace using process/namespace lifetime evidence. Identify every affected mount tree, mount ID, bind mount, propagation/ownership and writer/reference across relevant namespaces and processes. An operation must not proceed if this completeness cannot be established, especially for unmount, eject and power-off. An inactive filesystem in one mount namespace is not evidence that another namespace is idle.

Mount accepts only fixed reviewed native UDisks2 defaults or a separately qualified bounded option set, not caller-chosen mountpoint, arbitrary helper, file-system operation, executable content or open-ended mount options. Unmount must independently establish actual mount ownership and absence of busy writers; force/lazy unmount is forbidden. Busy or hidden references cause a hard denial, never a best-effort retry. Root filesystem, swap or other protected-mount ancestry remains disallowed regardless of a UDisks2 hint.

The candidate observer pins the process and namespace during the Polkit
check. It compares complete mount records by ID, checks each visible parent
and requires a whole-root leaf without propagation for the selected mount.
Two same-namespace reads share a suspend-aware deadline and cannot overlap.
The worker pins the launcher and compares both live mount trees. Monitor
mount events and inspect each task's namespace and file references in both
processes. Require a direct filesystem match, nodev and nosuid. Check the
mount root and ordinary mount ID against mountinfo and retain the unique
kernel mount ID between successive observations of the mounted state.
The unique ID identifies a mount within one boot. It proves neither the
user who mounted it nor the absence of other writers.
The original session must still be bound through execution. A private mount
or matching path alone cannot establish who mounted it.

For each sibling, check locks on files backed by its device number and
locks on the block node's own filesystem and inode. Retain the node set
in the bound generation. A path-only handle pins the inode during the
scan and closes before inspecting worker descriptors. An empty advisory
lock table cannot prove exclusion across namespaces.

The original worker arms a bounded [inotify](https://man7.org/linux/man-pages/man7/inotify.7.html)
watch on the pinned device directory before the first drive sample. It
compares queued events to the full group through the last policy check.
A target event or incomplete stream invalidates the attempt permanently.
Separate nodes, earlier opens and races after the final check still require
independent exclusion. Control must not carry this pre-dispatch assumption
across a native operation that can itself open the device.

### Independent observation and kernel enforcement

Control alone decides admission and commit. It must name the exact
transaction, attempt, caller generation and affected resource group.
The independent observer reports bounded native facts. The enforcement
mechanism can only restrict conflicting access. Only the authenticated
original login can request the approved UDisks2 method. Neither auxiliary
component receives the executor, Polkit credentials or general dispatch.

The Linux adapter pins the process and its mount namespace, checks start
ticks and examines two complete task descriptor tables. The disposable
guest observes one externally pinned process and one whole disk. The
observer never enters that namespace, duplicates a descriptor or reads
its contents. The same-process mount checks still apply to the managed
caller. A missing reference in one process is never global evidence.

For an already mounted selection, require corroboration against the
[UDisks2 transient mount record](https://storaged.org/udisks/docs/UDisksState.html).
Compare the expected single normal-form record for the original UID,
device and independently observed mount point with the protected file
before and after checking the unique kernel mount ID. Reject extra rows,
fstab mounts, unsupported encoding, changed files and unreadable state.
[UDisks2 updates its cache before writing the file](https://github.com/storaged-project/udisks/blob/udisks-2.11.2/src/udisksstate.c).
An apparently matching entry can be stale. Require a separate binding
of the native mounting subject to this exact mount lifetime.

The private state directory belongs to root. Keep its mode and both
clients' privileges unchanged. In the opt-in profile, PID 1 holds the
[record comparison socket](../../packaging/udisks2/linura-storage-record.socket).
A [one-connection service](../../packaging/udisks2/linura-storage-record@.service)
runs with no capabilities or device access. It compares a digest of the
expected canonical bytes at one fixed path, retaining the original inode
across the client's independent kernel check. The return value binds
the record and its file generation. A client with the managed login's
group can test an expected digest for equality. It cannot retrieve raw
contents, choose a path, authorize an effect or invoke UDisks2 through
this endpoint. Resource exhaustion can deny observation. Fail closed.

Use the existing signed verification transition to bind Mount history.
Derive the future Unmount resource from independent readback of the
mounted generation, protected record fingerprint and authenticated UDisks2 invocation. Link the
original login, approved request, precondition, binding, graph and spent
handoff to that resource. Only a matching live acknowledgement permits
the attributed form. Recovery without that acknowledgement records a
distinct observation-only digest. Both must match the same lifetime on
subsequent reconciliation. Only the attributed form can satisfy the
historical check for Unmount.

Index the original request by principal and mounted generation in the
approved request journal. Read it back before signing. An orphan index,
a different committed Mount, or observation-only recovery supplies no
authority. Recheck the committed history before approval, after refresh,
before handoff and during recovery. Use the mounted generation as the
Unmount operation ID so relabelling cannot create a second transaction.
Still require independent current ownership and continuous exclusion.
The historical link cannot rule out a competing native caller.

An admissible isolation lease must cover the whole resource generation
and every relevant namespace from before final revalidation through
independent readback. The kernel must prevent new conflicting access
before the last search for earlier references. It must account for open
descriptions, mappings, mounts, in-flight operations, queued descriptor
transfers and kernel holders. Scope changes, expiry or enforcement loss
before dispatch veto the attempt. After possible dispatch, preserve
uncertainty and reconcile without replay. A replacement process cannot
inherit a release. Ensure teardown releases only this transaction's
restrictions and cannot release another outstanding restriction.

This assumes a managed kernel, trusted boot and service configuration,
and confinement of competing users and applications. A host with an
unrestricted independent administrator, an unmediated device alias or a
namespace outside enforcement is unsupported. The device cgroup challenge
demonstrates denial of a new open and continued readability of an earlier
descriptor. It cannot satisfy this lease. No production issuer is admitted.

The guarded provider additionally requires a [kernel receipt](../../packaging/udisks2/storage-fence.bpf.c)
for its read-only block metadata handle. Only a separately protected
[supervisor](../../packaging/udisks2/storage-supervisor.h) may hold the
mutable maps. It must install and pin every hook before attachment,
authenticate the handler thread and device inode, and bind the existing
Control reservation and cutoff. The handler checks its thread, method,
reservation, disk sequence and live ioctl access against a frozen
userspace projection. Revoke before testing final file destruction.
Keeper loss or interrupted drain requires retaining the fence. Never
adopt a previous installation or detach it to recover. This accounts
for one provider handle only. It cannot cover probing, kernel mount
references or admission, and cannot replace the existing device policy.

### Preventive admission on a managed host

The candidate profile dedicates a USB controller to managed media. Before
any untrusted workload or device, a trusted boot policy must cover every
root hub and companion port. Require both [USB authorization defaults](https://docs.kernel.org/usb/authorization.html)
closed. A device must first be witnessed unconfigured. Bind one admission
to that physical attachment, then its sole allowed storage interface,
disk sequence and complete group. Never adopt an already exposed
attachment by changing a default. Do not apply a blanket USB change on
a running desktop. Either action could affect unrelated hardware.

The opt-in Arch quarantine uses the existing
[usbcore boot parameter](https://docs.kernel.org/admin-guide/kernel-parameters.html)
to deny device authorization before udev. Require a dedicated deployment
with non-USB input, boot and recovery. The boot argument applies to
every USB bus. The same udev rule in the initramfs and installed root
closes interface authorization on already denying PCI xHCI hubs. It
restricts raw nodes and suppresses automount hints. It contains no helper
or admission grant. The default image does not select this mode.

Control and the original worker reject missing or ambiguous boot flags,
pin the running module parameter and recheck raw node identities and
permissions. A signed deployment must still protect the boot inputs,
prevent conflicting device managers and mediate every native provider
client. Neither a command line nor device permissions establish that
history. Until that is available, no device may leave quarantine.

For the [disposable signed boot](../qualification/s21-storage-deployment.md),
an independent operator must install the reviewed controller and pin a
qualification-only public key and exact deployment approval outside the
candidate job. Keep its one-use ledger outside guest rollback. Authenticate
the sealed kernel, initramfs, whole root and fixed boot policy before launch.
The host checks the live VMM separately from guest observations. These
checks confer no release authority, continuous exclusion or production
trust. Never issue a storage lease from a deployment signature alone.

In the dedicated virtio guest only, load the [root slice device policy](../../packaging/udisks2/90-linura-storage.conf)
and matching system and user slice rules with both hubs empty.
The root slice additionally permits devtmpfs to create USB character
nodes. The consumer slices deny that creation and no slice permits
raw USB opens. The [systemd device allow-list](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html#DevicePolicy=)
retains the boot disk and non-USB console. Before attachment, require the
expected unit and effective policy. Challenge raw USB opens and alias
creation from a privileged process, including positive controls. Every
descendant, including the guarded provider, inherits this restriction.
A child cannot grant the missing block access. The [kernel device controller](https://docs.kernel.org/admin-guide/cgroup-v2.html#device-controller)
does not revoke existing references, govern all filesystem I/O or prevent
a privileged manager from rewriting policy. Keep device admission closed.

Control keeps `PrivateDevices=yes`. Its admission review uses a dedicated
PID 1 socket accessible to the authority account. The same observer image
that compares mount records runs in a separate service as an unprivileged
dynamic user with no capabilities, closed device access and a read-only
view of devtmpfs. This mode cannot run as root. The root record service
retains its private devices and cannot handle USB review. A single
connection selects bus and port, revalidates before protected interaction
and finishes against held pins and a fresh sample. Each response binds
the coordinates, phase and generation. No device handle crosses the
boundary. Socket loss, stale evidence or a changed generation ends the
review. A successful response conveys no authority to configure a device.

Keep `RestrictSUIDSGID=yes` on both observers. The
[systemd syscall filter](https://github.com/systemd/systemd/blob/main/src/shared/seccomp-util.c)
can report `ENOSYS` for `openat2`. Only on that result, apply the display
observer's pinned directory walk to storage metadata. Reject symlinks,
parent traversal, mutable parents and any change of unique mount ID,
including a same-filesystem bind mount. Require the final read handle
to match its path-only pin. Never reopen a device for I/O. All other
lookup errors remain terminal.

The selection adapter observes the unconfigured attachment before a
block identity exists. The only candidate layout is one high-speed or
SuperSpeed bulk-only SCSI interface with one bulk endpoint per direction.
Reject additional configurations, functions, alternate settings and
descriptor tails. A matching layout cannot authenticate a peripheral.
Hold the original device authorization attribute through configuration,
require a still-denied driverless interface and retain its authorization
attribute through binding. Each transition consumes the previous observation.
Use one bounded window for the sequence. A fresh observer cannot start
from an already configured disk. An inotify queue can veto unexpected
writes, including changes reverted between reads. It cannot authenticate
the writer, count coalesced writes or guarantee continuous exclusion.

The first independently sampled drive must follow the interface observation.
Bind the descriptor digest into the existing physical generation. Retain
the original pins through the live invocation, including the independent
postcondition samples. A successful live commit and reconciliation may
return the pins for a subsequent separately reviewed operation. Recovery
has no such transfer. The signed Mount history remains mandatory.

Device and interface authorization expose a new kernel resource. Neither
the observer nor a filesystem approval may perform them. A Mount review
already requires the specific block and filesystem generation, unavailable
in quarantine. Before adding a grant, qualify a separately reviewed managed
admission path and enforce native client and device confinement before the
first write. A test fixture changing the device attribute cannot satisfy
this requirement.

The admission candidate uses `linux-usb-admission` and
`storage.quarantine.observe`. Identify it before filesystem discovery by
boot, controller path, port, descriptor bytes and raw device generations.
Use the insertion digest as the only request suffix. Bind the original
session and confinement generation into the signed precondition. The
protected review identifies the port and the consequences of probing.
The UDisks2 dispatch adapter rejects this reservation. The admission
adapter must reject every UDisks2 reservation.

Only an acknowledged live admission through Control can return the
corresponding history. Compare it with the original retained attachment
before accepting any later request. Neither a public success receipt nor
a reconciled record after restart can replace that pairing. The history
does not establish the continuing enforcement required at dispatch.

Before driver binding, confine every route to the device, including
USB and SCSI passthrough, device nodes, provider requests and access via
other namespaces. Only supervised consumers with accounted references
can receive access. Close admission before draining them. A drain must
also account for mappings, descriptor queues, in-flight work and kernel
holders. An unknown consumer, failed drain, loss of supervision or a
different insertion blocks release. Retain the fence through readback.
A restarted observer can report fresh facts but cannot reconstruct an
unobserved admission history or adopt the old attempt.

The current adapter requires a single direct storage function on a PCI
xHCI controller with two root hubs. It checks both buses for unexpected
attachments and pins their device and interface defaults, bus numbers,
controller class and selected device authorization alongside the disk
sequence. Recheck both inventories and the pinned attributes across
subject revalidation. These checks can veto a change but cannot certify
the history of either bus. The deployed
login has no controller-wide pre-exposure supervisor, mandatory mediation
of all native UDisks2 clients or trusted accounting of every permitted
reference. [Device cgroups](https://docs.kernel.org/admin-guide/cgroup-v2.html#device-controller)
check device access. A queued [descriptor transfer](https://man7.org/linux/man-pages/man7/unix.7.html)
and a surviving [mapping](https://man7.org/linux/man-pages/man2/mmap.2.html)
need separate controls. A process-local syscall filter cannot supply
system-wide coverage. [BPF LSM](https://docs.kernel.org/bpf/prog_lsm.html)
requires an active backend and a qualified policy covering the complete
lifetime. Its availability alone proves neither.

The missing guarantee is a generation-scoped transition from mediated
access to quiescence. It must close all further grants before counting
outstanding references, acknowledge drain only when conflicting use is
impossible and preserve that exclusion until explicit release or safe
reconciliation. Neither the sampled attributes nor an empty process
scan provides it. Evaluate a boot-managed deployment before introducing
a new kernel subsystem. No custom kernel or lease issuer is selected.

## 4. Whole-group protection for eject and power-off

An enclosure may share power with multiple logical units, card-reader slots, partitions or separate drives. Before either physical operation, derive **all** affected siblings from attested USB/sysfs/provider ancestry and ensure no unlisted member, foreign-seat member, mounted filesystem, open writer, protected system object or uncertain device is present. The absence of a provider block object is not proof that its sibling cannot be affected.

For the pinned Arch profile, bind the broker UID, PID and sender to
the [UDisks2 service](https://github.com/storaged-project/udisks/blob/udisks-2.11.2/data/udisks2.service.in)
and its running systemd invocation. Both endpoints independently derive
this identity. A restart invalidates the signed scope even if the same
disk remains attached. No drop-ins or alternate launches are accepted.

Only a typed empty UDisks2 block configuration admits a candidate. An fstab entry can redirect the mount despite fixed request options. A removable USB block inventory cannot establish the absence of other functions on that device. Require a single storage interface for removal and corroborate both physical port links for power-off. A matching port pair does not establish independent electrical switching.

The executor must not silently unmount siblings or change another drive's power state to satisfy an earlier request. Revalidate the complete physical group immediately before execution. Ejectability and power-off support are different capabilities and each needs an exact independent hardware postcondition. A lost device object, unplug event or a successful reply alone is not positive proof of either action. If no meaningful oracle exists for the hardware, do not claim verified success.

## 5. One Control authority and narrow execution

Control1/Authority1 owns the canonical eleven-stage lifecycle:

**Request → Observe → Plan → Validate → Authorize → Prepare → Execute → Verify → Commit → Audit → Reconcile.**

Register each approved operation/risk, exact allowed state keys, provider and resource in the trusted registry; do not treat `contracts/v010-s21-design.toml` as executable. Each plan binds the real subject, native session/seat epoch, exact target and group, operation, provider-owner and medium generation, approved arguments, policy decision, human approval scope/expiry and independently observed preconditions.

The existing durable authority store must persist and *atomically reserve* the single-use dispatch before the first possible native side effect. An independently protected worker consumes a non-forgeable, one-use, exact-bound handoff, rechecks all relevant facts and invokes precisely one method with fixed arguments. No arbitrary D-Bus method/option forwarding, formatting, partitioning, filesystem repair, force operations, shell helpers or escalation fallback. Workers never plan, approve, mint grants or rewrite the resource. Merely checking hashes of a user-supplied payload does not authenticate a handoff.

Dispatch outcomes distinguish definite pre-effect rejection from possible dispatch and uncertainty. Timeouts, lost replies, hotplug, PID or bus-owner changes, process crashes, blocked audits and durable-store interruptions **never** trigger redispatch of a possibly executed operation. An inverse mount/unmount requires a *new* user-approved transaction, not implicit rollback. Eject or power-off cannot be undone by a guessed automatic remount or repower.

## 6. Independent verification and recovery

For Mount, the original-session worker binds a digest of the returned path to the authenticated one-use acknowledgement. Control checks that digest against the independently observed mount point on every live verification. Missing or inconsistent receipts prevent live completion. The digest stays in the current exchange and supplies no ownership evidence to recovery.

The verifier is a separately trusted, read-only native observer. It must obtain a **later** source- and identity-bound snapshot independent of executor acknowledgement. For mount and unmount, verify the relevant namespace(s), precise filesystem and mount tree, absence of unexpected side effects, unchanged underlying medium, and all pertinent references. For eject and power-off, use a separately qualified hardware signal for the **specific** physical outcome. A D-Bus reply, exit status, cached `Can*` permission or object disappearance alone is never sufficient.

The durable transaction records prepared, potentially dispatched, verified, committed, aborted/blocked and indeterminate states with effect and generation integrity. Upon restart, lost reply, provider replacement, mount namespace shift or media substitution, perform **observation-only reconciliation**; neither Control nor the worker repeats an uncertain effect. Missing proof remains indeterminate/recovery-blocked with explicit diagnostics. A later unrelated unplug must not be credited as prior successful eject. New action means new observation, plan, authorization and dispatch permit.

For filesystem recovery the signed login commitment also binds the original
direction, inventory and kernel mount tree excluding just the selected
mount points and corresponding isolated leaf. The full precondition remains
bound to the effect. After a Control restart two newer agreeing reads must
prove the expected mount state and reproduce the preserved scope. Neither
agreement nor a matching request hint proves the mounting user or excludes
competing writers. Drive removal requires separate positive evidence.

## 7. Qualification and activation

Qualification must include exact-source Level A with **real UDisks2/Polkit** and disposable devices, and adversarial cases covering subject substitution, root permission laundering, session/seat swaps, PID reuse, provider-owner replacement, stale device path and `diskseq`, hotplug, incomplete siblings, active root/swap, writer/holder/bind mounts across namespaces, other-user mount ownership, malicious options, permission denial, successful reply without effect, partial failure, duplicate dispatch, crash/restart, failed audit and no-blind-replay recovery.

Physical Level C/Q11 separately requires maintained real USB devices to substantiate physical eject, power-off, multi-device group behavior and data integrity. Synthetic Rust tests, a loop block device, or a VM cannot be described as physical proof. Independent evidence admission must bind exact source, guest, policy and device identity; preserve all inherited security, CI, v0.5/v0.6/v0.9, S17 and v0.10 gates.

Implement and qualify mount, unmount, eject and power-off **individually**, in that order where feasible. Keep every unqualified operation disabled. No passing ADR/docs check, candidate Polkit preflight or partial implementation changes `interactive_workstation.evidence_ready`, S21 acceptance or release support.

## Consequences and rejected alternatives

This architecture costs more than direct `udisksctl` calls and may reject cases other desktop tools permit. Fail-closed behavior is preferable to claiming safe removal without identifying every affected medium or its data-loss exposure.

Rejected alternatives: root-origin UDisks2 execution claimed as the user's permission; a second storage-specific authority plane; arbitrary caller-supplied methods or mount options; one generic "safe eject" operation; one observer's mount namespace as a global oracle; inferred physical success from disappearance; and replay after ambiguous dispatch.

**Current PR #261 status:** Control models admission and the four managed UDisks2 operations and the original-session worker has distinct review and single-use dispatch exchanges. Protected approval and SQLite recovery have local tests. No storage isolation profile is qualified. Live admission, independent native recovery and disposable-device transactions remain open.
