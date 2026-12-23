# ADR 0051 — Account for namespace-local loopback broadcasts on stock Arch

- Status: Proposed
- Refines: ADR 0045, ADR 0046 and ADR 0050
- Scope: observation in the exact-source S21 disposable Arch guest

## Problem

The original display witness must exclude an unseen connector, driver, bus or
power transition. Equal connector IDs and geometry after a disconnect and
reconnect do not prove continuity. Linux assigns a global sequence number
before delivery and routes some broadcasts only to one network namespace.
The [pinned kernel producer](https://github.com/archlinux/linux/blob/4498b7f9a5ba741370b6ca880fa047cee00c8d11/lib/kobject_uevent.c)
can also fail after allocating a number.

The [ordinary-release diagnostic](https://github.com/linura-org/linura/actions/runs/48659909871)
observed one Polkit helper, three increments and no initial-namespace messages.
On the same stock kernel, concurrent creation of three isolated namespaces
produced nine increments and zero messages. The namespace-specific socket
broadcasts the loopback receive queue, transmit queue and interface additions.
Each must be individually identified before Root can exclude a lost display
event. A global count by itself cannot distinguish these cases.

## Decision

Keep the original socket, kernfs descriptors, power epoch, event and sample
budgets, freshness windows and permanent invalidation. Supplement the multicast
stream with positive sequence evidence for three exact foreign-namespace
loopback additions. A missing number still invalidates continuity. Every
accepted number consumes one event from the same budget.

The candidate uses stock Linux fentry on `netlink_broadcast`. A fixed loader
in the verified disposable bundle starts once with no new privileges and only
`CAP_BPF` and `CAP_PERFMON`. It accepts no commands, filters or program inputs.
It checks the initial network namespace, running kernel release, build ID,
sysfs and BTF digest before loading either program. The new in-kernel program
source is dual licensed so Linux can load the tracing instructions under the GPL.
The loader exits after pinning the two links on bpffs. No Linura service gains
capabilities, BPF system calls, kernel writes or a new message interface.

The listener verifies the kernel's own foreign uevent socket, multicast group,
source metadata and linear packet bounds before examining any payload. A
forwarded userspace packet retains a sender socket even when its port is zero.
Require byte-exact loopback rows including field order, embedded terminators,
decimal sequence and final terminator. Only a sequence reaches the 64-slot
foreign event bank. Missing, malformed, conflicting or overwritten proof cannot
explain a gap.

On active login changes, [systemd 261.3](https://github.com/systemd/systemd/blob/v261.3/src/login/logind-seat.c#L276-L333)
refreshes device access through UUID-tagged synthetic change events. This
includes the [DRM device nodes](https://github.com/systemd/systemd/blob/v261.3/rules.d/70-uaccess.rules.in#L46).
The fresh login required for compositor replacement exercises this path.
Neither a UUID nor an unchanged connector identifies the producer.

For initial-namespace kernel change broadcasts, a second 64-slot bank records
the exact sequence and emitting process ID in one atomic word (42 and 22 bits
respectively). Values outside those bounds produce no evidence. Restrict
collection to root tasks named systemd-logind. Authenticate the unique login1
owner and root credentials around acquisition of its pidfd before subscribing.
After receiving a batch, require a fresh iterator traversal, every corresponding
sequence and PID, the original D-Bus identity and a live original descriptor.
The [read-only iterator](https://docs.kernel.org/bpf/bpf_iterators.html)
exports exactly 1,024 bytes. Userspace cannot write either bank. The process
identifiers remain private to the protected observation mechanism.

This second bank can never explain a gap. Each refresh requires the actual
datagram with the exact ordered device fields and canonical v4 UUID. Restrict
DRM refreshes to the bound primary and its DRM directory's render nodes.
Other supported access refreshes cover the guest optical drive, generic SCSI,
udmabuf, rfkill and the virtual ALSA sequencer and timer off the bound ancestry.
For every candidate, independently read the device-number link relative to
the original sysfs mount. Its exact target must equal the datagram path.
Never follow the link or open the device. Unknown fields, real DRM notifications,
topology changes, missing evidence and producer replacement
still invalidate continuity. No device permission, session identity or
authority derives from a refresh.

At subscription Root holds the private pin directory and both original inodes.
Each drain reads a new traversal of that same iterator. A subscription begun
without a publisher can use only its original gapless multicast stream.
Replacing the publisher cannot restore a lost witness. The only consumers
are inside the Linux observation adapter. Policy, Control, execution, protected
interaction, current scanout verification and recovery retain separate roles.

## Alternatives

Polling cannot exclude same-identity reconnects. Socket overflow indicators
cannot attest to pre-delivery failures. Listening across namespace IDs missed
all nine events even with elevated capabilities because creation preceded ID
assignment. The pinned build does not expose a usable tracing target on the
earlier kobject producer. Dropping Polkit network isolation, predicting a fixed
counter delta or restarting the subscription would change the trust boundary.
The separate kernel-patch experiment remains outside this candidate.

## Compatibility, verification and lifecycle

Only the existing x86-64 Arch snapshot is eligible. The stock package
`linux-7.2.6.arch2-1-x86_64.pkg.tar.zst` has SHA-256
`0cb7a38236285170db963826d2515c0de81b83b66ba4236da5a85ee6bc932362`.
The running build ID is `42241b645e9f700d41f21d002e7aac6223dcf125` and BTF
SHA-256 is `49209108e240cf3997e805ed37bc2aeb9cca85cf3074be3993ab4d5d4bf80db1`.
These internal layouts are version specific. Recheck the upstream producer,
sender metadata, BTF offsets, function IDs and iterator ABI whenever updating
the kernel. Refuse an unavailable hook or incompatible kernel. Never enable
tracing by changing lockdown, sysctls, the Polkit unit or Root's sandbox.

The workflow builds one loader per source, binds its digest into the guest
bundle and checks the guest measurement against the builder's digest outside
the guest. The pin lifetime ends with the disposable boot. Failed setup
discards the guest. The loader has no production installation or upgrade path.
Any proposal for general deployment needs separate privilege, packaging,
update and teardown review.

Require independent kernel-specific review of the program and loader,
adversarial tests for loss, namespace churn, link replacement and hotplug,
then complete exact-head Level A qualification and independent whole-PR
review. A successful observer diagnostic cannot satisfy a native case. Public
mutation stays unsupported. ADR 0049 still governs Level B and C evidence.
