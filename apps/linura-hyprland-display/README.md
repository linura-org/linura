# S21-2 pinned compositor integration

This source integration targets the Hyprland and Aquamarine archives in
`contracts/hyprland-display-integration.toml`. It is part of PR #259/S21-2.
The complete display UI belongs to S21-6; cross-domain and physical workstation
acceptance remain S21-7/release work. Building the compositor and qualifying its
display execution, restoration and S17 lock safety are S21-2 requirements.

## Build environment

`contracts/s21-hyprland-build-environment.toml` defines a disposable Arch x86_64
build environment, using the repository's existing fixed Arch cloud image and
2026-09-16 archive snapshot. `/mnt/linura-data` supplies guarded storage; it does
not supply an operating system or SDK.

The specification includes the compositor's runtime and build dependencies,
GLES3 headers/link libraries (`libglvnd` and Mesa), Glaze, protocol scanners,
Aquamarine and the Hyprland libraries. Repository database digests fix dependency
resolution, native pacman signatures remain mandatory, and explicit SDK package
versions/hashes reject mismatched headers and partial upgrades. Glaze 7.2.0 is a
separately digest-pinned, signature-verified archived package: snapshot Glaze 8
cannot satisfy the upstream `find_package(glaze 7...<8)` contract. CMake network
fetching is disabled for compositor builds.

Prepare the environment from a clean checkout with the existing dedicated
storage configuration:

```bash
bash scripts/run_codex.sh python3 tools/hyprland_display_build.py prepare \
  --run s21-display-sdk-unique-run
```

This downloads and verifies the contract-pinned base image and reuses
`qualification/v010/shell-runtime/prepare-substrate.sh` with fresh guarded
`vm`/`temporary` destinations. The builder automatically invokes
`tools/hyprland_display_environment.py` for this contract, checks repository
metadata before installation, verifies package versions, and runs a GLES3/Glaze
CMake probe before sanitizing the image. Its manifest binds the contract,
builder, dependency verifier, installed inventory and resulting image digest.
It contains neither Linura source nor build outputs and is not qualification
evidence. The existing runtime substrate remains a separate contract.

For both local builds below, place the pinned Aquamarine archive beside the
Hyprland archive as `aquamarine.tar.gz`. CI fetches both inputs and checks
their SHA-256 digests before preparing the SDK. The offline staging step checks
each digest again and verifies the four resulting backend source digests.
The [Arch 0.15.0-2 recipe](https://gitlab.archlinux.org/archlinux/packaging/packages/aquamarine/-/raw/0.15.0-2/PKGBUILD)
uses the same upstream Aquamarine archive. Its [BSD notice](LICENSE.aquamarine)
also accompanies this integration.

The compositor privately links this backend in both builds. The SDK and guest
retain their original packages. The backend adapts
[Aquamarine's disconnect fix](https://github.com/hyprwm/aquamarine/pull/410)
to a verified disconnected route. For KMS, GBM gets a separately opened,
authenticated nonmaster on the same primary device. Mesa software scanout
requires dumb-buffer operations unavailable on render nodes. Closing even
an empty lease invalidates the original kernel witness. Neither change supplies
scanout evidence or qualifies hotplug or recovery.

Build from a clean exact-source checkout with the resulting image.

```bash
bash scripts/run_codex.sh python3 tools/hyprland_display_build.py build \
  --archive /checked/input/source-v0.56.2.tar.gz \
  --prepared-image /checked/vm/s21-hyprland-build.qcow2 \
  --prepared-manifest /checked/vm/s21-hyprland-build.json \
  --run s21-display-build-unique-run \
  --acceleration tcg --jobs 1
```

The input image/manifest must belong to checked dedicated storage. The builder
creates a new disposable overlay, stages the digest-verified upstream archive
with exact reviewed source edits, and copies the selected native integration.
Large inputs, logs, VM images and compiler outputs stay in guarded run storage.
`--development` explicitly permits work in progress and cannot qualify a Git
head. Exact-source mode rejects changes before/after the build. Neither mode
claims runtime, rollback or S17 qualification merely from successful compilation.

On a memory-constrained host, the same prepared SDK can supply an unprivileged
native-speed build without installing its packages on the host:

```bash
bash scripts/run_codex.sh python3 tools/hyprland_display_build.py export-sdk \
  --prepared-image /checked/vm/s21-hyprland-build.qcow2 \
  --prepared-manifest /checked/vm/s21-hyprland-build.json \
  --run s21-display-sdk-export-unique-run --memory-mib 2048

bash scripts/run_codex.sh python3 tools/hyprland_display_build.py namespace-build \
  --archive /checked/input/source-v0.56.2.tar.gz \
  --sdk-archive /checked/export/arch-sdk.tar \
  --sdk-manifest /checked/export/build-result.json \
  --run s21-display-namespace-build-unique-run --jobs 1
```

The export contains packaged SDK files and public package metadata. It excludes
home directories, private keys, password databases and Linura build outputs.
The namespace engine requires an existing `bwrap`, verifies the SDK digest and
package inventory, mounts the SDK read-only, and exposes only the checked build
directory and temporary directory as writable. It has no network access or host
source mount. This is another engine for the same pinned build contract, not a
new acceptance environment. Existing Level A KVM runtime qualification remains
required. Use fresh run names; failed or development runs cannot be relabeled as
exact-head qualification.

## Safety boundary

The compositor owns the bounded BOOTTIME restoration timer and preserves all
unrelated monitor-rule fields through a typed overlay. Reply acknowledgements
are not native verification. Continuations require the original native client
connection; another connection cannot disarm the timer using copied correlation
fields. Apply, confirm and explicit revert also require fresh kernel-peer and
root-systemd evidence for the exact immutable `linura-security-owner@UID.service`
launch. Binding the private global checks this before allocating a client slot;
ordinary same-UID clients cannot exhaust the protected-owner capacity. The
original invocation remains bound to the connection and reservation. A same-UID
process, replaced owner, stopped service or unavailable system bus cannot mutate
or retire the timer. An admitted replacement owner can observe old reservations;
the compositor's automatic recovery remains independent of this admission.
Each probe retains a pidfd and shares one
250 ms deadline; it neither starts a service nor relies on a POSIX session ID.
Linura's production caller must separately pass Control's canonical
managed authority and prepared native-owner admission. The private protocol is
an adapter mechanism, not a policy grant or public SDK.

The owner's display and coverage queries each bracket their independent
observations with two fresh `get_topology_snapshot` reads. Each read checks
inventory, build identity, fence state and both clocks. These read-only
snapshots cannot configure an attempt or supply presentation evidence. The
separate full snapshots still drive first-frame verification and its independent
readback against the original deadline. Neither path renews that deadline.

The private prepared handoff now carries Control's exact sealed effect through
the root session executor. Rust validates the full native sample; the protected
owner immediately rechecks its digest and original timestamp on the same
connection before a one-use apply. A response can acknowledge an attempt, never
verify a layout or authorize keep/revert. Production status uses validated
durable correlation and cannot replay. Public mutation remains disabled pending
protected decisions, durable compositor-loss restoration and native acceptance.

The production continuation transport now carries Control's consumed, durably
recorded protected choice through the independently supervised root executor.
The owner rechecks session, topology, settled lock/input coverage and the complete
desired target before Keep, then uses only the original connection's single
decision reservation. Both native clocks retain the original dispatch deadline;
expiry, clock rollback, replacement or a duplicate cannot renew it. Revert first
acknowledges Restoring; a later native observation and independent Control
verification must prove restoration. Decision hashes and acknowledgements are
not credentials or postconditions. Missing native protected interaction still
blocks public activation; no ordinary UI or original-approval fallback exists.

Component tests exercise transaction and timer boundaries. They are not a
substitute for the exact pinned compositor build or native execution, rollback,
process-loss, hotplug and S17 coverage qualification. Required unexecuted checks
keep PR #259 incomplete and draft.

Output bindings additionally compare bounded native connector, EDID, physical
size and advertised color/HDR facts on every inventory refresh. An in-place
identity change advances both the output generation and topology generation;
unchanged object pointers and mode lists cannot preserve the old identity.
Missing optional EDID remains supported, including headless outputs. Malformed
or over-budget metadata makes the inventory unavailable. Layout/DPMS results
are separate from identity, so an approved mutation does not invalidate itself.
Exact-SDK regressions exercise these facts on the actual Aquamarine output type;
they do not replace live hotplug or protected-frame qualification.

The retained native inhibitor is checked with a zero-wait FIFO/CLOEXEC/liveness
probe after acquisition, on snapshots and before owned writes, including the
last native commit boundary and both direct-scanout paths. Peer loss, invalid
descriptors and unexpected input latch the lease as lost, refusing further
commits or successful verification even if a FIFO peer subsequently reopens.
Pending output state cannot escape through a later renderer commit. This cannot
silently reacquire a fence or replay compensation. Normal rendering with no
retained transaction or a healthy fence remains available. Kernel FIFO tests
cover both peer-loss directions and reopen without lease revival; full native
logind restart/race qualification and durable recovery remain required.

The native display apply request now requires the actual consumed private
interaction resource on its original, freshly attested connection. Its retained
scene survives client/resource loss through a compositor-owned mutation fence.
Owned writes invalidate old frame evidence before modesetting; fresh hardware
completion on every enabled head and accepted disable submissions are required
before native terminal retirement. Failed recovery keeps the opaque/input fence
and power inhibitor. Rejection before effects releases only its reserved scene.

Keep and explicit Revert require a separately consumed, purpose-bound native
decision. The private decision request retains the original attempt's wall and
BOOTTIME bounds, roles, physical input bindings and native commit high-water
marks, and reconfigures all enabled heads at their new logical geometry. Dormant
heads have private roles staged before Apply. A saved Apply epoch cannot confirm
or revert; automatic compensation remains confined to the original baseline.
Control's sealed decision challenge now reaches this retained scene through the
private owner adapter. The owner preserves the original reviewed material and
requires a fresh physical Keep/Revert choice, input/frame generations and a
one-use receipt before the separately prepared root continuation can proceed.
Expired, denied, replaced-owner and uncertain calls cancel only that exact scope.
This composition does not enable the public Authority1 methods: compositor-
replacement restoration and real multi-output/adversarial runtime acceptance
remain required before public activation.

The private Control safety adapter preempts display choice before lock/power
review or native sleep coverage coordination. Original compensation and its
opaque/input/power fences stay compositor-owned. Control polls actual retirement
within a nonrenewable two-second BOOTTIME budget; unavailable, late or unresolved
restoration cannot advance S17. Prepared lock acquisition also checks the native
display fence. This mechanism grants no lock/power authority, and its overlap
behavior still requires real native qualification.

The private native identity witness also carries the actual DRM backend's device
major/minor and connector object ID, obtained from its retained descriptor and
output object. The owner validates this source-versioned binding before hashing
and projecting metadata. Duplicate or malformed bindings fail closed; explicit
non-DRM outputs remain read-only without mutation checkpoint qualification.
These facts are required comparison material for recovery, not proof of kernel
lifetime across compositor replacement. These facts alone enable no restoration.

Native rule witnesses use bounded `LNRL:2` lineage. The actual native selection
point captures the selected index and ordered selectors before wlr overrides.
Separate `LNDR:2` records retain the underlying and effective owned fields,
including automatic placement/scaling and complete custom modelines. The wlr
source kind, committed owned-field mask and original integer refresh are explicit;
a lossy float-Hz value cannot reconstruct the original millihertz.
No source, an actual live wlr client and a retained restored projection are distinct.
Only the restored kind carries its original checkpoint hash; it never claims to
recreate the historical client. The projection is bound to the actual output key
and retained monitor/output identity, so pointer reuse cannot transfer it.
The protected receiver validates the complete canonical
preimage before hashing it; truncated, nonfinite, rounded, out-of-range or
noncanonical data cannot become a baseline checkpoint. Reconstruction refuses a
different live selector and copies only owned display fields into the matching
current rule. It preserves the live rule list/precedence and unrelated settings.
In-process rollback compares both actual selected owned sources while changing
only the Linura overlay. An unrelated selector-list edit need not strand that
compensation; no native config or wlr state is overwritten by it. Prepared native
comparison includes all rule, output-identity and ownership witnesses, so equal
geometry cannot hide drift between capture and mutation. Component tests
exercise malformed bytes and the actual pinned upstream rule projection.

Older schema-1 preimages with `LNDR:1` or `LNDR:2` remain historical, bounded,
validated bytes; they are not migrated, deleted, admitted to a new reservation
or projected as complete restoration sources. Native clients accept only
`LNRL:2`; the private JSON preimage remains schema 2. Historical `LNRL:1`
records retain their exact bytes and original live-client meaning, and cannot be
advertised/reserved as fresh state. Per-head and whole-payload
bounds remain unchanged. The enclosing immutable `LNRJ:1` checkpoint format and
its dispatch binding are unchanged.
This codec does not persist a checkpoint, establish kernel continuity or admit
restoration; the compositor-loss recovery and native acceptance gaps remain.

The source integration now defaults to a startup presentation fence. The
supervised protected owner transfers one original independent-protection socket,
bound to the actual native invocation, installed image/integration and login/seat.
Pending or retained recovery history remains opaque with ordinary input blocked.
Every initial scanout buffer is rendered opaque; ordinary/direct-scanout commits,
late hooks, cursor and focus/input paths retain the fence. Held native input
drains before ordinary focus. Lost descriptors and service replacement cannot
rearm admission. This grants no restoration effect and changes no S17 lock state.
Portable tests cover the descriptor lifetime, one-use private wire transfer and
input routing; real native first-frame/crash acceptance is still required.

The separate private `restore_original` request consumes a one-use original Root
endpoint, full canonical material, exact deadline/sample clocks and the actual
consumed Recovery scene. Its writer merges only owned selected-rule fields into
live rules, retains selective recovered wlr projections and remaps only exact
prior overlays. Native source kinds/origins remain explicit. Lost scope, partial
writes and unknown state remain fenced. Native mode retries cannot replace an
owned recovery source. Acknowledgements are nonterminal; independent proof,
durable linked results, qualified release, retention cleanup and real native
acceptance remain required before public mutation activation.
