# S18-9 — add unified network controls

**Status:** Read-only Control1 overview implemented. Native mutations remain unavailable and full qualification is pending.
**Milestone:** v0.10.0 / S18-9.
**Development profile:** `arch-hyprland-v1`.
**Stacked review base** is #270. The WIP branch is a development reference only.

## Ownership and dependencies

The read-only interface consumes the observations introduced by #268. Proposals and effects depend on accepted authority, protected input and capability integrations in #269 through #274.

Normative WIP engineering references:
- [S18 Phase-1 architecture](../workstreams/v010-s18-network-phase1.md), [implementation breakdown](../workstreams/v010-s18-pr-decomposition.md), and [machine-checked decomposition](../../contracts/v010-s18-pr-decomposition.toml).
- [Proposed NetworkManager authority ADR 0055](../adr/0055-s18-networkmanager-authority.md) and [nine inactive network-operation candidates](../../contracts/v010-s18-design.toml).
- [Native acceptance](../qualification/v0.10.0-s18.md), [adversarial security dossier](../qualification/v0.10.0-s18-security.md), and [v0.10 workstation milestone](../milestones/v0.10.0.md).

## Planned source ownership and regression scope

- `apps/linura-shell/` — expected implementation or acceptance source ownership; add adjacent positive, denial, fault and regression tests only as needed.
- `apps/linuractl/src/` — expected implementation or acceptance source ownership; add adjacent positive, denial, fault and regression tests only as needed.
- `crates/linura-sdk/` — expected implementation or acceptance source ownership; add adjacent positive, denial, fault and regression tests only as needed.

Requirements: R18-UX-01, R18-UX-02, R18-REC-01.
Threat/failure coverage: T09, T10, T13, T14, T16, T18, T20, T21, T22, T23, T24, T26, T28, T30.

## Required implementation (not yet completed)

- [ ] Expose the same Control-owned typed capabilities in Control Center, Quick Settings, SDK, CLI and deterministic offline/no-model paths.
- [ ] Show provider/link/AP/profile/IP/DNS/routes and unknown/stale/portal states distinctly from independently proven reachability.
- [ ] Render exact risk/material impact, authenticated protected credential handoff and explicit denied/preparing/indeterminate/recovery states.
- [ ] No direct QML/networkmanager/nmcli/agent mutation; client never selects risk, native identity or authority.
- [ ] Qualify keyboard, pointer, screen-reader, scaled/multi-output, locked-session and screenshot/privacy behavior with negative regression tests.

## Required acceptance and outstanding blockers

- [ ] shellbridge-and-qt-integration
- [ ] a11y-keyboard-pointer-high-dpi
- [ ] offline-cli-sdk-parity
- [ ] All required backends accepted and integrated before presenting effects as available

## Architecture, security and non-claims

- This slice grants no new native operation or execution authority.
- Linura Control remains the sole owner of canonical `ReconciliationPlan`, authenticated principal, trusted risk floor, native operation admission and independent verification; no UI/provider/model-selected authority or generic privileged D-Bus/shell proxy.
- Maintain S17 protected identity, login/seat/lock and native secret safety, S21 display/power/storage safeguards, durable prepare/recovery and no-blind-replay for any managed effect, and safe offline/no-model recovery.
- The experimental SDK and CLI classify the same observation envelope using its receipt time, sequence and lifetime. This draft grants no execution authority or support status.
- Negative, malformed, stale, ambiguous, concurrent and restart situations remain fail-closed, not reclassified as successful observations or accepted approval.


## Acceptance before leaving draft

Require exact-head CI, Security, CodeQL, shell integration, applicable native acceptance and independent review. Preserve the existing stacked boundary until its dependencies are accepted. Physical release evidence remains separate.

## 2026-11-11 read-only Control1 network overview foundation

- [x] Added typed SDK read-only current/stale/untrusted classification for
  the **exact** NetworkManager connections observation tuple. Even a current
  native observation is reported only as observed; portal, independent internet
  reachability, DNS, routes, remote access and recovery are never inferred.
- [x] Added CLI network-status using the existing authenticated Control1
  **Observe** method. No nmcli, agent action, direct NM sender, mutation
  operation, credentials or profile data are exposed. The command explicitly
  reports unqualified lifecycle/profile changes as disabled and internet
  reachability as not independently proved.
- [x] Added bounded async Qt shell bridge that reads only Control1 Observe
  (single fixed provider/resource/capability). It rejects mismatched source,
  non-native authority, malformed DBus replies, stale/future/out-of-budget
  observations; it expires its current observation automatically, drops
  late results after close and exposes only two numeric inventory counts.
  The SDK, CLI and Qt surface require exactly the two bounded counts and
  three canonical source identifiers for this projection. Missing, stale,
  duplicate or foreign fields suppress the counts. No source identifiers
  reach the display. Counts include visible unsaved profiles and imply
  neither global completeness nor a usable route.
- [x] Added a shared read-only Network Status surface to Control Center;
  accessible text always discloses unknown effective connectivity and
  disabled mutations. Refresh only re-reads Control1.
- [x] Quick Settings uses the same component. Keyboard focus requests
  reveal the selected item in each panel. The existing routing signal
  remains unchanged. The source digest tracks this change and requires
  independent review alongside the shell and image packaging checks.
- [x] Added pure classifier/CLI SDK, native C++ and Qt offscreen surface
  negative tests for mismatched source, expiry, synthetic data and disabled
  controls. The Qt test is a CPU component fixture, **not** native Wayland,
  real assistive technology or physical workstation evidence.
- [ ] Native Control1 read-only observation integration and original-user
  Level A/B acceptance, actual event/freshness truth in supported environments,
  trust-boundary parity across every SDK/CLI/UI flow, screenshot/privacy
  audit, high DPI, keyboard/pointer/screen-reader and maintained Level C/Q11
  hardware evidence remain outstanding.
- [ ] Profile, lifecycle and credential effects remain disabled pending
  approved S18-5/6/7/8 backend authority and recovery. No QML/native bridge
  method grants or sends a network change.
