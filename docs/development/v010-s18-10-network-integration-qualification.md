# S18-10 — qualify native network integration

**Status** — Passive guest diagnostic implemented. Integrated acceptance remains blocked on the accepted #267 through #275 stack.

**Development profile** — `arch-hyprland-v1`, v0.10.0. The independent review base is #270.

## Passive guest diagnostic

Use a clean checkout of the exact source under test. Record the full Git SHA,
base image digest, immutable package snapshot, guest identity and run ID in the
existing qualification record. Run
`bash scripts/run_codex.sh python3 -I qualification/v010/networkmanager/stage.py "$SOURCE_SHA" "$RUN_ID"`.
The host checks a clean checkout before and after the locked offline build,
reserves fresh guarded storage, selects one observer library test executable
and records its digest with the guest runner and lockfile. Retain the output
with the run. Use the retained probe and matching runner only, verifying the
recorded digests during transfer. Copy the executable as `probe` and copy
`qualification/v010/networkmanager/passive.py` from the reviewed diagnostic
commit into an isolated guest working directory. Use a regular non-root login,
a private executable mode (0500) and a connected managed device.

Run `python3 -I passive.py "$SOURCE_SHA" "$PROBE_SHA256"` with the recorded
values. The script checks a sealed in-memory copy against the expected digest,
executes both tests from that same immutable descriptor,
uses the fixed system bus, checks a root-owned unique daemon before and after
each probe and rejects missing, filtered or skipped tests. It retains only
aggregate test status and a digest of the boot, bus, owner and PID. Failed
runs publish no successful diagnostic. Never supply arbitrary binaries.

The source argument is expected metadata. The host must bind the binary to the
checkout independently. This script cannot attest a guest image or a build.
Run `python3 -m unittest discover -s qualification/v010/networkmanager` for
parser and identity regressions. Use the existing qualification lanes for
admission. Software emulation, unit tests and this passive diagnostic do not
establish native A/B/C, protected credentials, execution or release support.

## Ownership and dependencies

Normative WIP engineering references:
- [S18 Phase-1 architecture](../workstreams/v010-s18-network-phase1.md), [implementation breakdown](../workstreams/v010-s18-pr-decomposition.md), and [machine-checked decomposition](../../contracts/v010-s18-pr-decomposition.toml).
- [Proposed NetworkManager authority ADR 0055](../adr/0055-s18-networkmanager-authority.md) and [nine inactive network-operation candidates](../../contracts/v010-s18-design.toml).
- [Native acceptance](../qualification/v0.10.0-s18.md), [adversarial security dossier](../qualification/v0.10.0-s18-security.md), and [v0.10 workstation milestone](../milestones/v0.10.0.md).

## Planned source ownership and regression scope

- `qualification/v010/` — expected implementation or acceptance source ownership; add adjacent positive, denial, fault and regression tests only as needed.
- `docs/qualification/` — expected implementation or acceptance source ownership; add adjacent positive, denial, fault and regression tests only as needed.
- `tests/acceptance/` — expected implementation or acceptance source ownership; add adjacent positive, denial, fault and regression tests only as needed.
- `tools/` — expected implementation or acceptance source ownership; add adjacent positive, denial, fault and regression tests only as needed.

Requirements: R18-QUAL-01, R18-REL-01, R18-UX-02.
Threat/failure coverage: T01, T02, T03, T04, T05, T06, T07, T08, T09, T10, T11, T12, T13, T14, T15, T16, T17, T18, T19, T20, T21, T22, T23, T24, T25, T26, T27, T28, T29, T30.

## Required implementation (not yet completed)

- [ ] Establish source/guest/provider/boot/owner/subject and observed pre/postcondition binding for each accepted native network operation.
- [ ] Exercise real NM native A, interactive B and maintained physical NIC/Wi-Fi Level C/Q11 separately; VM and mock are not physical support.
- [ ] Adversarially prove hotplug, rfkill, owner restart, Polkit denial, credential cancellation, lost reply, route loss, partial dual stack and no blind replay.
- [ ] Verify GUI/CLI/SDK, no-model and offline recovery parity and S17 secure lock/S21 power/display/storage integration.
- [ ] Run exact-head canonical CI, security, CodeQL, native qualification, inherited v0.9 tests and evidence admission; release support remains planned otherwise.

## Required acceptance and outstanding blockers

- [ ] level-a-source-pinned-real-networkmanager
- [ ] level-b-real-quickshell-accessibility
- [ ] level-c-maintained-physical-wifi-q11
- [ ] q12-q14-inherited-security-and-recovery
- [ ] Entire nine-PR dependency closure and real source-pinned A/B/C evidence required; no synthetic Q11 promotion

## Architecture, security and non-claims

- This slice grants no new native operation or execution authority.
- Linura Control remains the sole owner of canonical `ReconciliationPlan`, authenticated principal, trusted risk floor, native operation admission and independent verification; no UI/provider/model-selected authority or generic privileged D-Bus/shell proxy.
- Maintain S17 protected identity, login/seat/lock and native secret safety, S21 display/power/storage safeguards, durable prepare/recovery and no-blind-replay for any managed effect, and safe offline/no-model recovery.
- The diagnostic reads the service and runs a reviewed observer test binary. It cannot grant an operation, authorize dispatch or produce a release receipt.
- Negative, malformed, stale, ambiguous, concurrent and restart situations remain fail-closed, not reclassified as successful observations or accepted approval.
- This is the **integrated qualification** slice: simulated/VM results never substitute for nonvirtual physical Wi-Fi/hardware Level C/Q11 proof. Source/guest/boot/owner/provider/session/subject lineage and inherited gate admission must refer to actual accepted implementation heads.

## Acceptance before leaving draft

Run the required canonical, security, CodeQL, inherited and specialized gates on the accepted combined source. Record interactive and physical results separately. Require independent review before final integration.
