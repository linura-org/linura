# ADR 0051: Prove display kernel event continuity across network namespaces

- Status: Proposed
- Refines: ADR 0046, ADR 0049 and ADR 0050
- Scope: Linux original and replacement display protection on the exact S21 qualification platform

## Context

The original Root process must prove continuous kernel evidence from before it
samples the display until a protected operation finishes. Connector and power
snapshots can corroborate that evidence. Equal snapshots can still follow a
disconnect and reconnect, including when a connector reports the same identity
and geometry after the change.

Linux assigns the global `uevent_seqnum` before it routes the event. An event
tagged with an isolated network namespace can advance the watermark and reach
only that namespace. In exact-source KVM run 48659909871, each of two protected
approvals started one Polkit helper. Each interval advanced the global watermark
by three with zero matching events in Root's network namespace. The original
protected Apply and Keep completed. Root refused ordinary release immediately
after the second approval because the original sequence could not be completed.
See the [retained run](https://github.com/linura-org/linura/actions/runs/48659909871)
and [Arch Linux producer](https://github.com/archlinux/linux/blob/4498b7f9a5ba741370b6ca880fa047cee00c8d11/lib/kobject_uevent.c).

Stock `NETLINK_LISTEN_ALL_NSID` requires an assigned peer namespace ID and
capabilities in the relevant user namespaces. A temporary namespace can send
events before an observer can discover it. Socket overrun notification also
cannot cover loss before allocation and delivery to the socket. udev and
userspace logging depend on the same limited transport or report independent
activities without exact event provenance. Source-pinned tracing would depend on
private function layouts, kernel configuration, loader privileges and lockdown
policy. Changing the Polkit sandbox would change a separate security boundary.

## Decision

Add one read-only notification to the pinned Arch Linux kernel. Keep the regular
kobject stream, its sequence and its delivery unchanged. At the point where a
genuine kernel network-device or network-device queue event is routed to a
foreign namespace, also send its original sequence, action and exact path to a
separate initial-namespace multicast group. A subscriber must be in the initial
network and user namespaces with effective UID 0. The
notification carries no device environment, process identity or other namespace
payload. Queue evidence requires the kernel's actual transmit or receive queue
object type. Synthetic events, moves and other classes gain no separate
observation. A missing notification leaves the watermark gap unresolved.

Root retains a single kernel subscription and the existing held sysfs and power
descriptors. Kernel origin and destination group identify the record type. Root
validates its exact version and framing, checks the event path against the held
connector ancestry, and requires one authenticated record for every global
sequence through the independently read watermark. It can buffer reordering
within the existing event limits and deadline. Malformed, duplicate, missing,
out-of-budget or unexpected records, all DRM events, and relevant ancestor
events still invalidate the witness. The same requirements apply to replacement
Root and compositor lifetimes. No historical record revives a lost witness.

Control retains canonical planning, authorization, revalidation and independent
verification. The kernel provides continuity facts to the hardened display
protection service. It receives no execution request, operator intent, approval
or credentials. The extension adds no Root userspace capabilities, command
interface, service or public mutation support. Stock kernels can still provide
their ordinary stream and can establish continuity only when it is complete.
Level A evidence relying on the extension must attest the actual running image.

## Compatibility, maintenance and qualification

The initial source is the Arch `v7.2.6-arch2` release, commit
`4498b7f9a5ba741370b6ca880fa047cee00c8d11`, matching the base guest's kernel
line. Rebase against a reviewed Arch source pin on kernel upgrades. Verify
source, patch, build configuration, running image and guest boot identities.
Treat the resulting kernel as an uncached qualification build input. Install it
once into a disposable derivative of the verified stock runtime image. The
stock image and general shell-runtime lane keep their original kernel. The
derived image stays in the runner. Retain its digest and match the actual
running kernel build ID on each cold boot, including resets, before accepting
case evidence. Review future use of the multicast group during
rebases. An upstream interface providing the same completeness and provenance
could replace the private extension after qualification. Scope expansion into a
general event subsystem requires its own prerequisite change.

Require independent kernel-specific review and tests of unprivileged and
namespaced admission, normal and isolated producer ordering, burst and allocation
loss, synthetic and conflicting records, exact same-connector reconnect, device
rebinding, suspend, cold boot, Root replacement and the original source and
deadline checks. Follow those checks with the complete exact-head Level A
matrix. ADR 0049 continues to govern deferred Level B and C execution.
