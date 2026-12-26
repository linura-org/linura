# ADR 0056: Adaptive compute and execution without a second authority or scheduling engine

- **Status:** Proposed
- **Date:** 2026-12-26
- **Refines:** ADR 0006 (authority and intelligence), ADR 0017 (bounded probes), ADR 0018 (canonical plan review), ADR 0022 (development pipeline), ADR 0023 (exact release bytes), ADR 0032 (operation classification) and ADR 0043 (development and qualification storage)
- **Activation:** None. This records a post-v1 strategic direction and development experiment policy; it adds no dependency, capability registration, supported machine profile, effect, release claim, evidence exemption or v0.10 slice.

## Context

Dependency-aware execution, precise invalidation, critical-path prioritization,
bounded concurrency, selective rebuilding and measured adaptation can improve
latency and resource efficiency without reducing correctness. The
[rustc-brr exploration](https://github.com/eisbaw/rustc-brr) is motivation for
measuring development-build costs, not a production dependency, compiler
replacement, or evidence of a speedup on Linura.

Linura already has a causal system graph, bounded provider observations,
freshness contracts, deterministic dependency/conflict resolution,
no-change reconciliation and a protected dependency-input caching policy.
None is replaced by a generic computation graph. A causal system relation
is not necessarily a computation dependency; an authoritative observation
is not interchangeable with a memoized result.

[Evolunor's adaptive execution/build proposal](https://github.com/ProdKit-dev/evolunor/pull/5)
builds on stacked work for general computation dependencies, exact read
witnesses, incremental invalidation/reuse, single-flight and revision
continuity; it proposes resource-bounded critical-path scheduling,
provisional computation, selective artifact/relink work and adaptive
strategy evaluation. Neither the stacked implementation nor the proposal
is a stable interface or a qualification claim. Linura must neither reimplement that engine nor depend on an
unreleased implementation. The existing separate linura-compute repository
is a reserved future subsystem, not an implemented service.

## Decision

**Optimize computation, never relax authority.** Keep one local Linura
authority path and establish distinct owners:

| Owner | Owns | Does not own |
| --- | --- | --- |
| Linura Core / Control | Local host identity, capacity and observation truth; intent, capability, risk, policy, budget and resource admission; scoped execution, independently observed effects, durable recovery, audit and reconciliation | Generic task DAG scheduler, cross-workload memoization or adaptive-learning engine |
| linura-compute (future, optional) | Workload/resource/placement domain contracts; user-owned pool discovery, authenticated node offers, job/attempt/lease and fencing semantics, workload boundary and transport adapters, placement translation, checkpoint/artifact transfer and connection-loss reconciliation | Host mutation authority, privileged remote shell, generic critical-path scheduler, universal incremental-build/cache engine, agent coordination |
| Evolunor (optional integration after qualification) | General task dependencies and readiness, single-flight, precise computation witnesses, incremental content/revision reuse, critical-path/resource allocation proposals, bounded provisional work and strategy evaluation | Linux resource identity, effective policy, trust/approval decisions, host admission, native effects or verification |
| linura-substrate (optional) | Portable isolated execution where supported (for example, a qualified Wasm workload adapter) | Mandatory runtime for all workloads or independent policy authority |
| Fleet/enterprise/hosted integrations (optional) | Enrollment, organizational policy overlays, external capacity/provider adapters, fleet views and approved commercial allocation | Required local connectivity or independent native execution permission |

The host remains usable if every optional service is absent. The future
compute coordinator may accept explicit host selection and deterministic
domain-specific feasibility filtering/admission requests in standalone mode;
it does not grow another general scheduler. Generalized scheduling or
adaptation may be enabled through a reviewed, versioned, least-privilege
Evolunor adapter; unavailable or incompatible advice falls back to explicit
placement, deferral or denial, never silent bypass. License, data boundary,
compatibility, operational isolation and independent qualification must be
reviewed before adding any dependency or transporting real workloads.
Neither project commits to a wire protocol or implementation in this ADR.

### Linura-native dependency-aware observation and planning

Extend the existing query/observation plane rather than introducing a new
truth store. Refine query execution to observe only relevant provider facts
where permitted, retain their typed identity and freshness, coalesce
compatible reads, and prioritize safety-critical/deadline-bound probes with
bounded per-provider and aggregate CPU, memory, I/O, concurrency and time.
Order required observations by the dependencies of the current question,
not by a global scan; expose missing, stale, partial or contradictory facts.
Respect provider collection granularity and independent observation contracts.

For derived projections or candidate plans, record the exact authoritative
inputs used (including relevant absence/range/completeness observations),
provider/resource/capability identity, generation/epoch, provenance,
observation validity, and schema, intent, registry and policy revisions
where applicable. Invalidate impacted derived outputs on relevant change;
unrelated changes should not force unrelated work. Lost events, changed
provider incarnation, unknown dependencies, expired validity, or
incomplete coverage force conservative invalidation and authoritative
re-observation. No equivalence of outputs may suppress needed freshness,
review binding, or independent verification. Use generic dependency and
reuse mechanisms from Evolunor only if independently qualified for this
boundary; Linura owns the meaning of its facts and all acceptance rules.

Read-only anticipatory probing and provisional derivation are optional and
must obey scoped consent, budgets, cancellation, isolation and freshness.
Classify any activity with external effects before choosing its Control
path under ADR 0032; credentials, data egress, charges, reservations and
native changes cannot be hidden in speculation. Provisional output never
grants authority, launches an unapproved effect or satisfies independent
verification. A change to bound review inputs must be handled according to
ADR 0018, not suppressed by cache equivalence.

### Host admission and distributed workload boundary

An eventual workload request describes workload identity and immutable
inputs, owner, required resources and isolation, device/hardware and
runtime compatibility, data locality/egress, deadlines, resource/cost
limits, interruption/checkpoint policy and result verification criteria.
All proposals refer to authenticated host/resource identities and observed
capacity; an advertisement or scheduler recommendation is not admission.
The local Control path classifies each operation, checks policy, authorizes
and prepares managed effects, executes under scoped OS-native credentials,
enforces limits, verifies independently, and reconciles. No second
privileged daemon or lifecycle is introduced.

The coordinator translates eligible alternatives into bounded placement
requests, with explicit constraints for RAM, CPU, storage, I/O, network,
GPU/device access, energy/thermal limits, availability and isolation as
applicable. Evaluate total cost (queue, startup, transfer, computation,
result verification and cleanup) against local execution; remote capacity
is not always faster or cheaper. Protect interactive responsiveness,
system-critical services and recovery capacity. Shared/disaggregated
resources, distributed GPU/multi-node jobs, preemption, migration and
checkpoint resume require explicit provider semantics and evidence;
none is assumed from network connectivity. Reserve/release and chargeable
allocation are classified effects, not speculative scheduler writes.

Versioned advisory requests and responses must bind workload, resource
identity/generation, constraints, request/revision and expiry. Only the
admitted attempt may exercise its scoped, revocable allocation; use
durable attempt identity, idempotent control requests, leases/fencing,
cancellation, independent result/effect verification and reconciliation of
orphaned allocations. Partition, restart, ambiguous execution and duplicate
delivery must not create duplicate effects, charges or blind retry. A
remote receipt or result digest alone cannot establish host state or
semantic success. Secret references never become portable secret values;
input/output transfer is separately scoped and integrity-checked.
No automatic failover, external execution, migration or credential
sharing unless explicitly authorized and qualified.

### Development-only performance experiments

Preserve ADRs 0022, 0023 and 0043 and existing cache contracts without
change. Screen pinned-toolchain builds on an opt-in isolated development
host with sufficient disk/RAM; compare clean, warm/no-op, leaf edit and
shared-dependency edit, controlled job counts, and optional supported
linker/line-table profiles, and selective rebuild/relink where the pinned
stock toolchain supports it. Measure wall/CPU time, peak memory, disk/I/O,
cache behavior, timing and output equivalence appropriate to each build.
Use the common Evolunor screening method after review, or ordinary pinned
Cargo commands; do not fork a second generic benchmark harness. The
workspace Rust build is only one slice of Linura; QML/CMake, system
qualification, native runtime behavior and release reproduction are
separate measurements. Never infer a performance win from the external
project or one unrepresentative measurement.

Use separate scratch targets per variant, explicit opt-in and resource
termination; keep measurements local by default. Local incremental outputs
are development hints only; no shared output cache, cache-policy change,
compiler fork, compiler pin change, CI job suppression, qualification
shortcut or release-evidence substitution. Production effects and
canonical release builds are not experiments.

## Qualification and rollout

This is an additive strategic track, not a rebaseline of any current
milestone. Start with interface/ownership and adversarial fixtures; then
qualify one explicit local CPU workload and resource enforcement via
existing Control; only then introduce a user-owned remote pool with
failure/recovery evidence. Add device/GPU, edge and cloud adapters only
under separate support and security contracts. Independently qualify any
Evolunor adapter before enabling adaptive placement or provisional work.
Every step must work without hosted services; actual release inclusion is
a separately reviewed milestone decision. A supported resource/workload
matrix is per provider, host profile and operation, never class-wide.

Required acceptance families before promotion:

- Compare incremental/targeted observations and plans with full reference
  recomputation; cover negative/range dependencies, unrelated/relevant
  changes, generation replacement, missed events, expiry, policy and
  schema changes. Ensure independently verified external effects never
  use cached verification.
- Measure query latency, provider calls, critical-path wait, peak memory,
  CPU and I/O, deadline/cancellation behavior and worst-case bounds on
  supported hosts; compare against the existing bounded baseline.
- Prove an unavailable, malformed, compromised or stale advisory engine
  cannot create authority, weaken a bound or block ordinary local recovery.
- Inject oversubscription, host spoofing, stale offer or grant, duplicate
  attempts, partition, coordinator/host restart, lease expiry, cancellation,
  corrupt artifacts, partial checkpoint, unauthorized transfer, budget or
  tenant escape, ambiguous completion and orphaned-resource recovery.
- Compare explicit local execution and optional pool/engine strategies
  under fixed workload and policy; include transfer/verification overhead,
  energy/cost where observable and interactive/system impact. Require
  correctness/authority parity and declared acceptance limits; do not
  enable a strategy merely because a benchmark becomes faster.
- Keep exact-head repository, security, VM/native and release gates
  unchanged. No qualification or machine-support promotion follows from
  this ADR or an isolated microbenchmark.

## Consequences

Linura can become an adaptive host/resource control system without
duplicating Evolunor's generic computation machinery. Local authority and
native break-glass recovery remain mandatory; external intelligence and
capacity are replaceable, scoped participants. The optional compute
subsystem must earn its interface and implementation boundaries through
separate reviews; no empty runtime scaffolds or speculative version
promises are required.
