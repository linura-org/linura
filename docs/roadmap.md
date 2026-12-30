# Roadmap

This document is Linura's canonical forward-looking roadmap. Released capability claims are defined by the frozen release contracts and qualification evidence under `docs/releases/` and `docs/qualification/`; this roadmap must never be used to expand a published release claim retroactively.

The machine-readable companion contract is `contracts/roadmap.toml`. Repository validation requires the release spine in this document and that contract to stay synchronized. Version meaning is additionally constrained by [Versioning and public release policy](versioning-and-release-policy.md).

## Roadmap principles

1. **Trust boundaries before product breadth.** Linura proves identity, observation, planning, authority, durability, execution and verification as separate milestones before broadening to many system domains.
2. **Code presence is not support.** A crate, binary, provider stub, workflow artifact or UI surface does not become a supported capability until its release contract and qualification evidence say so.
3. **Models are untrusted proposers.** Agent/model integrations may produce typed proposals, but they do not gain policy, authorization or mutation authority.
4. **No generic privileged escape hatch.** System domains use narrow typed capabilities and provider-specific executors rather than a generic privileged shell runner.
5. **Independent observation proves effects.** Executor success is never sufficient evidence that intended machine state was reached.
6. **Local authority remains standalone.** Remote control, hosted Library sync, model providers and enterprise services remain optional integrations rather than prerequisites for local operation or recovery.
7. **Version numbers describe proven capability/support slices.** Pre-1.0 minor releases may introduce externally testable Experimental capability slices; patch releases repair an already-published minor line; v1.0 is reserved for the first Stable supported end-user contract.
8. **Machine classes are support targets, not domains.** Workstation, server and edge share Linura's authority model but require separately qualified machine/platform profiles; fleet is an optional overlay across those classes, not a fourth local machine class.

## Canonical managed-mutation architecture

Linura already locks the authoritative eleven-stage managed-mutation lifecycle. Roadmap changes may refine how a stage is implemented or split its proof across releases, but they must not silently redefine this lifecycle:

```text
request / intent
→ observe
→ plan
→ validate
→ authorize
→ prepare
→ execute
→ verify
→ commit
→ audit
→ reconcile
```

Canonical compact form: `request/intent → observe → plan → validate → authorize → prepare → execute → verify → commit → audit → reconcile`.

Human/model proposal handling is upstream of the authoritative lifecycle. Requirements, capability resolution, normalized desired state, deterministic diffing, policy evaluation, persistence mechanics and provider routing are typed implementation machinery *inside* the relevant lifecycle stages; they do not create alternative lifecycle stages.

For example, the v0.2 planning implementation expands the `plan`/`validate` portion approximately as:

```text
request / intent
→ requirements + capability resolution
→ normalized desired state
+ authoritative observation
→ deterministic diff / plan
→ structural validation
```

Domain implementations must compose through the canonical lifecycle rather than bypassing or replacing it.

Bounded probes, context-query orchestration, caching/coalescing and context projection are likewise implementation machinery around observation/planning/intelligence, not new authority or lifecycle stages. ADR 0017 fixes the boundary: providers expose bounded mechanisms, while Linura owns cross-provider orchestration/resource policy. This roadmap does not assign a speculative release number to a generalized query runtime; any pre-v1 implementation must be introduced only when a bounded milestone explicitly needs and qualifies it.

## Release spine

## v0.0.0 — architecture and trustworthy development foundation

**Status:** released  
**Claim class:** Experimental

Established the product/architecture contracts, repository-owned development and acceptance infrastructure, supply-chain/release controls, typed core boundaries and the canonical managed-mutation lifecycle model.

The presence of future-facing executor, First Boot, update, image or UI artifacts in the repository did not make those product capabilities supported.

## v0.1.0 — authoritative observation and causal system graph

**Status:** released  
**Claim class:** Experimental

Proved authenticated local caller identity, authoritative read-only Linux observation, evidence identity/freshness semantics, provider health and causal system-graph projection through deterministic public clients.

No Linura-managed privileged mutation was introduced.

## v0.2.0 — deterministic desired state and non-executable planning

**Status:** released  
**Claim class:** Experimental

Proved deterministic capability resolution, semantic-origin-preserving desired state, authoritative-evidence binding, deterministic diff/validation and retained non-executable plan previews.

Every public preview remains explicitly non-executable and carries `execution_authorized=false`. v0.2.0 absorbed the previously expected separate plan-only milestone, so the next milestone advances to the authority boundary instead of repeating planning work.

## v0.3.0 — policy, authorization, approval, and plan review

**Status:** released
**Claim class:** Experimental

Released the authority-side review boundary without introducing supported external mutation.

Released capabilities:

- typed deterministic policy outcomes such as allow, deny, require-approval and blocked;
- authenticated actor/principal and authorization context;
- evidence- and plan-bound authorization decisions;
- explicit approval requirements, approver constraints, expiry and revocation;
- policy/decision provenance and explainability;
- deterministic reviewed-plan lifecycle and fail-closed handling for unknown policy;
- transport-neutral authority semantics;
- proof that even an approved plan cannot mutate the machine in this milestone.

Models/agents remain unable to grant themselves authority.

## v0.4.0 — durable transaction and recovery foundation

**Status:** released
**Claim class:** Experimental

Released the durable state foundation required before Linura may depend on real external effects.

Released capabilities:

- durable request/idempotency identity across restart;
- durable binding between reviewed authorization, exact plan and evidence;
- prepare records and transaction state transitions;
- corruption/version handling for persisted transaction state;
- restart, replay and duplicate-delivery recovery;
- explicit indeterminate-operation representation and recovery rules;
- durable audit foundation for later execution evidence.

This milestone does not introduce managed external mutation merely because durable state exists. v0.4.0 retains no executor and no supported external-mutation capability; its published claim is bounded by the frozen release contract and qualification evidence.

## v0.5.0 — first narrow privileged executor and independent verifier

**Status:** released
**Claim class:** Experimental

Implement and qualify the first narrow privileged executor and independent verifier components **without yet supporting a Linura-managed external mutation as a product capability**.

Target capabilities:

- least-privilege typed executor with no generic shell authority;
- exact prepared-plan/effect binding;
- constrained privileged authorization plumbing suitable for later lifecycle integration;
- one deliberately narrow effect exercised only through disposable qualification authority;
- independent authoritative re-observation after the qualification effect;
- postcondition verification that does not trust executor self-reporting;
- failure-path, timeout and indeterminate-state component evidence;
- no public `apply`/managed-mutation surface and no release claim that users may rely on the qualification-only effect.

Any external effect in v0.5 qualification is test-fixture evidence for the executor/verifier components, not supported Linura mutation authority. The first supported managed external effect remains blocked until v0.6 integrates these components with authorization, durable prepare/recovery, commit, audit and reconciliation through the complete lifecycle.

## v0.6.0 — complete eleven-stage managed mutation

**Status:** released
**Claim class:** Experimental

Prove the first complete end-to-end execution of Linura's already-canonical lifecycle for one narrow capability, and only then permit the first bounded Experimental **supported managed external effect**:

```text
request / intent
→ observe
→ plan
→ validate
→ authorize
→ prepare
→ execute
→ verify
→ commit
→ audit
→ reconcile
```

The release must exercise success, denial, stale-evidence, crash/restart, executor failure, verification failure, indeterminate outcome and reconciliation paths in disposable system acceptance. A supported mutation must be bound to the exact authorized plan/prepare state and independently verified before commit.

Only after this milestone is complete should broader system-domain mutation become normal roadmap work.

## v0.7.0 — persistent intent lifecycle and local Linura Library

**Status:** released
**Claim class:** Experimental

Turn the trustworthy mutation core into durable local user-owned configuration state.

Target capabilities:

- persistent intent, requirement, desired-state and causal-lifecycle records;
- durable local Linura Library for setup/profile revisions;
- save/export/import/adopt semantics;
- suspend, supersede and retire lifecycle operations;
- safe cleanup/removal-impact analysis based on causal ownership;
- format versioning, migration, corruption handling, backup and recovery;
- portable definitions without making hosted synchronization a dependency.

## v0.8.0 — agent interpretation / IntentProposal

**Status:** released
**Claim class:** Experimental

Add provider-neutral model/agent interpretation only after the deterministic authority and lifecycle foundation exists.

Target capabilities:

- natural language and agent inputs normalized into typed `IntentProposal` values;
- local, hosted and enterprise model adapters behind one proposal boundary;
- explicit uncertainty/assumption provenance;
- deterministic validation before proposals can become authoritative typed intent;
- human/policy approval paths appropriate to risk;
- complete operation without any model provider.

A model never receives direct executor, policy-admin or unrestricted system authority.

## v0.9.0 — First Boot and supported reference environment

**Status:** released
**Claim class:** Experimental

Prove a coherent Linura installation/adoption/recovery path on one explicitly bounded Experimental reference environment. ADR 0029 defines the exact QualificationEnvironment and provisioning boundary while ADR 0003 remains active for the first interactive workstation PlatformProfile.

Target capabilities:

- First Boot with offline/default/Library/import and unattended-local provisioning paths;
- interactive-owner and prepare-for-another-owner flows with deterministic deferred enrollment;
- versioned, bounded, integrity-bound declarative Provisioning Manifest input that carries no authority;
- exact Ubuntu 24.04 LTS server / amd64 / QEMU-TCG / headless QualificationEnvironment qualification;
- exact-source Linura installation, update/migration and native recovery integration on that base environment;
- bounded bootstrap networking with default-deny remote exposure and no implicit SSH enablement;
- typed hardware/reference discovery and reviewable adaptation with no generic vendor-script authority path;
- persistent-state migration/backup/restore qualification and restart-safe First Boot/provisioning state.

v0.9 does not claim a general-purpose full-disk/dual-boot/bare-metal Linux installer or a desktop/workstation experience. The pinned Ubuntu image is the base QualificationEnvironment; broader installer/PlatformProfile support and Control Center/shell/desktop surfaces require later explicit activation and evidence.

## v0.10.0 — complete Experimental Linura workstation

**Status:** planned  
**Target claim class:** Experimental

Implementation is advancing independently of the milestone's **release** status:
S17 session-security/power code is integrated, with a passing [exact-source
Level A native qualification run](https://github.com/linura-org/linura/actions/runs/40141305916)
on implementation SHA `a99511d5bd22afa5dcf7878a3fb9e0feca74c87f`.
Its machine-readable slice remains `planned` until PR #241 is merged and the
ledger's required merged-PR evidence is recorded. Broader S17 failure/interaction
cases, physical Q11 and complete v0.10 release qualification are still pending.

Deliver a complete daily-usable Linura workstation on the exact `arch-hyprland-v1` boundary while keeping the support claim explicitly Experimental. “Complete” describes the ordinary end-user product surface inside that declared profile; it does not imply generic Linux breadth or Stable support.

The required experience includes:

- **one machine model / one authority path:** intent, config, Control Center, keyboard, palette, quick settings, CLI and accepted agent proposals converge on trusted typed operations and Linura Control;
- **manual/no-AI completeness:** all supported ordinary workstation workflows remain usable without a model provider;
- **first-party shell experience:** Linura owns the supported panel/status/tray, launcher/workspace, command palette, quick settings, lifecycle notifications/OSD and lock/session experience;
- **core workstation controls:** supported network, Bluetooth, audio/media, display/brightness/power and removable-storage workflows use authoritative state and typed operation semantics;
- **desktop utilities:** screenshot/recording, clipboard/history, media integration and essential workstation entry points are coherent with the Linura shell;
- **applications and packages:** discovery plus supported installation/removal/default-app and package workflows remain typed, bounded and policy-controlled;
- **updates and recovery:** coordinated updates, snapshots, rollback/recovery and repair are normal user-facing workflows rather than specialist-only tooling;
- **personalization:** themes, wallpaper, fonts/icons and cross-surface visual behavior use the shared Linura design/token foundation;
- **Library/Setups/Profiles:** reusable local definitions and declarative configuration are first-class workstation workflows;
- **installation and First Boot:** at least one exact, bounded, independently qualified installation path reaches the supported encrypted `arch-hyprland-v1` workstation and its owner-enrollment flow; generic dual-boot/custom-partitioning/RAID support is not implied;
- **input and accessibility:** supported workflows have keyboard and pointer parity, semantic accessibility, reduced-motion behavior and qualified display-scaling/HiDPI states;
- **diagnostics and explanation:** authority, verification, audit, failures and recovery guidance remain inspectable.

The v0.10 interaction invariant is **many interfaces, one machine model, one authority path**:

```text
intent / config / Control Center / keyboard / palette / quick settings / CLI / agent
                                      │
                                      ▼
                           typed Linura state/actions
                                      │
                                      ▼
                               Linura Control
                                      │
                                      ▼
                            verified machine state
```

Declarative configuration is data, not executable authority. Keyboard shortcuts and graphical controls are invocation surfaces, not alternate privilege paths. Ephemeral desktop navigation does not need to masquerade as a durable managed mutation. External effects remain bound to ADR 0032 operation classes and the appropriate Control-owned lifecycle.

ADR 0031 remains authoritative for interface/authority convergence. ADR 0033 refines the product boundary: v0.10 now requires a **complete first-party workstation shell experience** rather than deferring panel, lock/session or other ordinary workstation surfaces until after v1. Hyprland remains the qualified compositor and upstream components may remain implementation dependencies, but an ordinary user-facing workflow required by the release contract cannot be omitted merely because an upstream component could supply it.

Implementation progress is machine-locked by `contracts/v010-workstation-slices.toml`: 32 required slices form an explicit acyclic dependency graph, completed slices require merged-PR evidence and a dependency-closed completion set, and every currently unblocked slice is a valid parallel-development frontier. Numeric slice order remains a stable scope/reference order rather than a mandatory coding queue. Integration is dependency-ordered, and code presence outside the ledger cannot silently broaden or shrink the milestone.

v0.10.0 is deliberately **Experimental**. Complete product scope at v0.10 does not imply Stable support.

## v1.0.0 — first Stable supported end-user Linura

**Status:** planned  
**Target claim class:** Stable

Promote the already-complete v0.10 workstation to Linura's first Stable supported end-user contract only when the declared reference scope has production-support evidence appropriate to a system layer. Phase 11 is therefore a support-maturity transition, not a deferred product-completeness phase.

The v1.0 release contract must bound exactly what is Stable and supported. Experimental providers/extensions may still coexist outside that boundary, but they must be visibly separate and cannot silently inherit the Stable claim.

Required v1.0 evidence includes, at minimum:

- the complete v0.10 ordinary-workstation workflow set remains coherent inside the Stable reference scope;
- explicitly declared supported machine class, distribution/desktop, architecture and hardware profiles with a qualification matrix;
- install/bootstrap, First Boot, update, migration and upgrade behavior for supported persistent state;
- backup/restore, recovery, rollback and indeterminate-operation procedures exercised under failure injection;
- complete privilege-boundary and threat-model review for every Stable mutating path;
- the canonical eleven-stage lifecycle proven for the Stable supported mutation scope;
- stable compatibility/deprecation policy for the public contracts on which the supported experience depends;
- resource bounds, long-running daemon resilience, fault/crash/power-loss testing and corruption handling appropriate to the supported scope;
- independently verified release provenance/reproducibility and rollback/recovery release procedures;
- diagnostics/support bundles with privacy/redaction guarantees;
- documented security-response, support and known-limitations expectations.

`v1.0.0` does not mean every Linura domain, machine class, provider, model adapter or enterprise feature is Stable. It means the exact complete-workstation reference contract named by the release has crossed the Stable support threshold with evidence.

## Beyond v1.0 — broader support and product expansion

After the first Stable supported reference contract, Linura can broaden Stable provider/domain coverage, workstation/server/edge platform matrices, compatibility guarantees and enterprise/fleet capabilities without weakening the local-first authority model.

No later capability may make remote control, hosted Library sync, model providers or enterprise services prerequisites for local operation, setup adoption or recovery.

## Post-v1 strategic tracks

These tracks preserve Linura's long-term product ambitions without assigning speculative version numbers. Exact release inclusion must be chosen explicitly through future milestone rebaselines.

### Personal operating environment

v0.10 establishes the complete first-party workstation baseline. This later track adds higher-order personal-environment capabilities rather than postponing ordinary desktop completeness.

- richer machine profile/personality composition;
- profile/setup capture from managed causal state;
- reusable workflow/Library integration and replay UX;
- advanced theming, personalization and cross-surface design-system evolution beyond the v0.10 baseline;
- declarative workflows and constrained derived UI surfaces;
- deeper accessibility and adaptive interaction beyond the v0.10 release gate;
- richer shell/widget composition that extends, rather than completes, the v0.10 workstation.

### Extension and sharing ecosystem

- capability-isolated extensions;
- signed manifests and update policy;
- canonical setup/profile serialization, content digests and optional signatures;
- optional Git, user-owned, hosted and enterprise Library sync providers;
- UI/workflow extension points;
- local, hosted and enterprise model adapters that retain proposal-only authority.

### Machine-class expansion

- **workstation** profiles including general, developer, AI/ML, creative and other interactive machine roles;
- **server** profiles including headless application/database hosts, container hosts, virtualization hosts and GPU/compute nodes;
- **edge** profiles including gateways, appliances, constrained edge-compute nodes and unattended systems;
- class-specific qualification for interaction model, resource constraints, hardware architecture, recovery, update and failure semantics;
- portable profile compatibility rules that never assume cross-class replay is automatically safe.

Workstation, server and edge are support targets over the same local authority architecture. They are not system domains and do not receive a second D0–D7-like maturity ladder.

### General-purpose provider breadth

- deeper networking, packages/apps, firewall, storage/recovery and boot providers;
- containers such as Docker/Podman through typed provider contracts;
- virtualization through provider-neutral VM resources with optional libvirt/QEMU/KVM, Incus or future adapters;
- users/sessions, credentials, printers/scanners, diagnostics and other domain providers;
- domain-specific verification, recovery and policy semantics proportional to risk.

### Context query and retrieval plane

- bounded probe contracts with explicit deadlines/cancellation/resource budgets;
- multi-provider query planning with bounded concurrency and deterministic routing;
- query coalescing, freshness-aware cache reuse and bounded materialized observation views;
- deterministic aggregation and explicit partial-result/provider-unavailability semantics;
- typed context projections for planners, UIs, diagnostics and agents;
- retrieval/RAG indexes that preserve source/provenance/freshness and remain advisory;
- larger semantic query languages built over normalized capability/resource contracts rather than transport-specific objects;
- optional fleet/cluster query federation with local authority, backpressure and partial-failure guarantees preserved.

A generalized query/retrieval plane must not turn cache or RAG output into authoritative state, and it must not introduce a parallel mutation/authorization path.

For [diagnostic investigations](adr/0056-adaptive-compute-and-execution-boundary.md#diagnostic-investigations), first qualify one local, model-free question with a known answer and an inconclusive case. Then combine evidence from independently qualified providers, demonstrate isolation under contention and compare estimated with measured work. Before enabling an external recipient, prove that scoped aliases, disclosure limits and claim references handle revocation and partial results safely. Expose eligible questions through existing capability descriptions. Each domain and recipient qualifies separately.

### Adaptive compute and resource orchestration

This additive strategic track follows [ADR 0056](adr/0056-adaptive-compute-and-execution-boundary.md); it does not alter v0.10, v1.0 or any already published scope. Workstation/server/edge remain machine classes; a compute pool is an optional topology. Sequence within the track:

- establish the versioned workload/host admission boundary, adversarial fixtures and licensing/compatibility review; refine bounded context queries and dependency-aware derived-plan invalidation using current authoritative observations;
- qualify explicit local CPU workloads, resource isolation and host enforcement with independent verification, cancellation, recovery and protected system/interactive capacity;
- introduce optional user-owned pools, authenticated offers, resource/attempt/lease/fencing contracts and integrity-checked transfer; qualify partition, duplicate delivery, expiry and crash recovery before any automatic remote placement;
- expand to independently qualified constrained edge, GPU/device, multi-node and external capacity adapters, locality and energy/cost-aware placement; checkpoint/resume, migration and preemption require separate provider semantics;
- integrate generic scheduling, incremental computation and measured strategy adaptation via an optional qualified Evolunor adapter instead of developing competing engines; require correctness parity and bounded total cost versus explicit local/baseline operation.

No host is made dependent on a remote coordinator or adaptive engine. Compute-specific resource and transfer protocols belong in the future `linura-compute` subsystem; local admission and effects remain Linura Control's responsibility. Hosted infrastructure and fleet integrations remain optional. Exact provider/profile scope and maturity must be independently qualified before support promotion.

### Supervised service continuity

After v1, extend [application supervision](application-supervision.md#service-continuity-after-v1) for cooperating services. Establish an explicit restart and bounded drain baseline first. Qualify listener continuity and local progressive routing independently. Permit active session or coupled state transfer only for verified build pairs with provider-specific fault, pressure and recovery evidence. Test encrypted sessions separately. Reuse the [ownership rules](adr/0056-adaptive-compute-and-execution-boundary.md#local-service-replacement) for eligible workloads before extending rollout across hosts. This optional track changes no existing milestone or machine support claim.

### Optional fleet and enterprise

- enrollment and mTLS identity;
- central policy and audit export;
- enterprise setup/profile catalog policy;
- fleet desired-state orchestration across workstation, server and edge nodes;
- staged deployment, health gates and rollback;
- enterprise model/provider controls.

Fleet, hosted sync and enterprise services remain optional integrations. Fleet is an **optional overlay**, not a fourth machine class. They never become prerequisites for local authority, local Library use, setup adoption or recovery.

## Independent maturity axes

Release versions are only one axis. Linura tracks the following independently:

| Axis | Question |
|---|---|
| Trust/lifecycle maturity | Which managed-mutation boundaries are proven end to end? |
| Domain maturity | How far has a specific domain such as services, networking, packages or virtualization progressed? |
| Contract stability | Is an API/schema Experimental, Preview or Stable? |
| Machine/platform support | Which exact workstation/server/edge + distribution/desktop-or-headless/architecture/hardware profiles are release-qualified? |
| Product experience | Which end-user workflows are coherent and supported? |

A domain can be implemented in source while still having no supported machine/platform claim. Experimental contracts/providers may coexist with a future Stable product scope when they are explicitly excluded from that Stable boundary. A VM can be used for qualification without VM lifecycle management being a Linura product capability.

## Target machine classes

The canonical target classes are `workstation`, `server` and `edge`, as defined in [Machine profiles](machine-profiles.md) and machine-locked by `contracts/roadmap.toml`.

- A **developer machine** is normally a workstation profile, not a fourth machine class.
- **Server** is a first-class headless/remote operating target, not merely a workstation with its GUI removed.
- **Edge** is a first-class constrained/unattended operating target with distinct resource, connectivity, update and recovery qualification concerns.
- **Fleet/enterprise** is an optional management/control topology across these classes, not a local machine class and not a replacement for local Linura authority.

Declaring a target class does not claim that any profile in that class is currently supported. Exact support comes only from release-qualified machine/platform profiles and evidence.

## Domain maturity levels

System domains use a capability maturity scale independent of release numbering:

| Level | Meaning |
|---|---|
| D0 — identified | Domain exists in the long-term inventory only. |
| D1 — contracted | Typed resource/capability/provider contracts exist. |
| D2 — implemented | Core implementation exists but is not system-qualified. |
| D3 — integrated | Public/control-plane integration exists with negative-path tests. |
| D4 — system-tested | Disposable-machine/system acceptance exists. |
| D5 — release-qualified | Exact-source release evidence exists for the bounded domain claim. |
| D6 — Experimental supported | A published release explicitly supports the bounded capability. |
| D7 — Stable supported | Compatibility/support guarantees have been explicitly promoted and qualified. |

The current [system domain map](system-domains.md) records sequencing classes, machine-class applicability and known release-qualified slices without assigning obsolete product-version promises to every domain. Workstation/server/edge applicability does not create another maturity scale.

## VM and virtualization boundary

Linura currently uses disposable QEMU/KVM virtual machines as **qualification infrastructure**. That harness is repository-owned test/release infrastructure and is not a product virtualization claim; see [Disposable VM acceptance](vm-acceptance.md).

Linura-managed virtualization remains a future system domain. A future virtualization provider may support libvirt/QEMU/KVM, Incus or other backends through provider-neutral typed VM resources and capabilities. No backend becomes a mandatory Linura architectural dependency.

A future VM lifecycle must use the same canonical eleven stages: request/intent → observe VM state → plan typed desired VM state/diff → validate → authorize → prepare → execute through a narrow provider executor → verify through independent re-observation → commit → audit → reconcile.

## Dependency gates

These gates are architectural, not merely scheduling preferences. Within v0.10, the slice DAG is authoritative for implementation ordering: parallel work is allowed only across graph-ready slices, completion must remain dependency-closed, and removing an edge to manufacture concurrency is an explicit roadmap rebaseline rather than an implementation shortcut:

- no supported managed external mutation may appear before v0.6 proves the complete eleven-stage lifecycle;
- v0.4 may establish durable prepare/recovery state but still has no external effect authority;
- v0.5 may exercise a narrow executor/verifier only through disposable qualification authority and must not expose or claim supported managed mutation;
- the first supported Experimental effect in v0.6 must depend on durable recovery, narrow execution, independent verification, commit, audit and reconciliation;
- broader domain mutation must not become normal scope before the complete v0.6 lifecycle is proven;
- agent interpretation must remain proposal-only and must not bypass deterministic planning, policy or authorization;
- First Boot/support claims require an explicit machine/platform profile and install/update/recovery evidence;
- v0.10 remains Experimental even when it becomes meaningfully usable;
- v1.0 must not ship until its exact supported reference scope satisfies the Stable contract requirements in `docs/versioning-and-release-policy.md`;
- high-risk domains such as storage, boot, security posture and virtualization must define domain-specific recovery/verification semantics before mutation support;
- workstation/server/edge support must be qualified per exact profile rather than promoted class-wide from one configuration;
- fleet/remote authority must remain optional and must not replace local authority or recovery;
- context-query/probe orchestration must not create a parallel authority/lifecycle path or allow cached/retrieved context to satisfy an unmet authoritative-observation requirement.

## Anti-drift governance

1. **Released milestone meaning is immutable.** A published version's capability meaning comes from its frozen release contract and evidence. Later roadmap edits may summarize it but may not broaden it.
2. **Future milestones may be rebaselined only explicitly.** A scope change requires a dedicated roadmap change in review with rationale, dependency impact and any necessary ADR or milestone-contract updates.
3. **The machine-readable roadmap contract must change atomically.** `contracts/roadmap.toml`, this document and the versioning policy are validated together where their invariants intersect.
4. **Scope absorption is recorded, not duplicated.** If an earlier milestone legitimately completes work previously expected later, the later milestone is redefined explicitly rather than implementing redundant work to preserve an obsolete label.
5. **Implementation does not self-promote.** Existing code, schemas, binaries or tests do not change the support matrix unless a release contract explicitly claims and qualifies them.
6. **Every active milestone gets a bounded milestone contract.** It must define goal, dependencies, required capabilities, trust invariants, explicit non-goals, evidence and exit criteria before release preparation.
7. **Every release writes the next-version handoff.** The frozen release contract must state what trust boundary can safely come next and what remains prohibited.
8. **Domains do not own release numbers.** Domain sequencing lives in `docs/system-domains.md`; exact release inclusion belongs in milestone/release contracts.
9. **Machine classes do not become domains or fleet roles.** Workstation/server/edge are platform-support targets; fleet stays an optional overlay and agent/AI stays an upstream proposal plane.
10. **Architecture shortcuts require explicit review.** Any proposal that bypasses typed capability resolution, policy, durable prepare, independent verification or local authority requires an ADR-level decision before implementation.
11. **Evidence wins over aspiration.** If qualification cannot support a planned claim, the claim is reduced or deferred; tests are never weakened to preserve roadmap optics.
12. **Stable is never implied by implementation volume.** Stable support requires an explicit contract promotion and qualification; conversely, the `v1.0.0` product version is reserved for the first such supported end-user contract rather than an Experimental marketing milestone.

## Roadmap-change procedure

A roadmap rebaseline should answer all of the following in the reviewing PR:

- What new evidence or implementation learning makes the change necessary?
- Does it alter any already-published claim? If yes, the change is invalid; published claims remain frozen.
- Which future milestone goals/dependencies move?
- Does any domain sequencing change?
- Does the target machine-class set or an exact machine/platform support boundary change?
- Does the change introduce or move mutation authority, persistence, agent authority, platform support or remote authority?
- Does it accidentally turn fleet/enterprise into a local machine class or make remote control required for local authority/recovery?
- Does it change the meaning of `v1.0.0` or any stability threshold defined by the versioning policy?
- Are milestone, domain, machine-profile, hardware, architecture, qualification, versioning and machine-readable roadmap documents still consistent?
- Can repository validation detect accidental reintroduction of the superseded roadmap shape?

The purpose of this process is not to prevent learning. It is to ensure that learning becomes an explicit architectural decision rather than silent roadmap drift.
