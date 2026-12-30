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

When a decision depends on several facts being true together, require
a provider snapshot or a validated combination of versions that proves
the required relationship. Two individually fresh observations can span
a device replacement. Recheck the binding at dispatch and require the
adapter to reject a changed target at use. If the provider cannot do so,
refuse that operation. Coalescing reads must preserve each caller's scope,
deadline and cancellation, including access checks at delivery.

Read-only anticipatory probing and provisional derivation are optional and
must obey scoped consent, budgets, cancellation, isolation and freshness.
Classify any activity with external effects before choosing its Control
path under ADR 0032; credentials, data egress, charges, reservations and
native changes cannot be hidden in speculation. Provisional output never
grants authority, launches an unapproved effect or satisfies independent
verification. A change to bound review inputs must be handled according to
ADR 0018, not suppressed by cache equivalence.

### Diagnostic investigations

A domain may publish a versioned, non-executable specification for a question
such as “Why did this workload stop making progress?” Declare applicable
resource kinds, candidate causes, typed prerequisites, required and optional
facts, freshness and coverage, supporting and contradicting predicates,
disclosure limits, work bounds and stop conditions. Reject unsupported
versions, unknown operations, dependency cycles and excessive expansion
before probing. Use registered capabilities and existing graph relations
to join sources. Similar names or timing alone cannot establish identity or
causation.

1. **Offer.** Derive eligible question identifiers and scope requirements
   from permitted capability descriptions. Listing them does no new I/O,
   reveals no hidden resources and starts no work. Clients can narrow the
   target or decline. An assistant may suggest a question. Only a separately
   admitted request can initiate collection. Bind the question version
   and effective scope at admission. A changed specification requires a new
   decision.
2. **Collect.** Control selects only the necessary probes under ADR 0017.
   Stop when the decision rule is satisfied, a required dependency is
   unavailable, consent ends or a bound is reached. Include checks for
   contrary evidence required by that rule. Request new consent before
   expanding scope. Classify every operation by actual consequences under
   ADR 0032. A probe that consumes a message, initiates a scan or changes
   state cannot run as an `AuthoritativeQuery`. Leave it outstanding for a
   separately admitted operation or report it unavailable.
3. **Explain.** Reuse `ObservationEnvelope`, graph lineage and `Explain`.
   Bind each checkable assertion to the precise source revision, field,
   unit, validity interval and, for a derivation, rule version and inputs.
   Recompute the predicate against that evidence. A reference that resolves
   can still contradict the claim. Distinguish direct observations, checked
   derivations, competing inferences, contradictions and unsupported claims.
   Mark missing, truncated, expired or incompatible inputs explicitly. An
   absent sample cannot prove a negative without coverage. If a required
   fact is unavailable, withhold the dependent conclusion and report why.
   Independent findings may remain visible within scope.

For example, an increasing queue depth and zero registered workers can
support a stalled-consumer hypothesis. If the worker inventory covers only
one partition, report that scope and leave the global worker count unknown.
Neither observation proves a deployment caused the stall. The result
cannot approve a repair or replace the verifier.

#### Isolation and disclosure

Bind each investigation to authenticated principal, purpose, target set,
recipient, policy and consent revisions, lifetime and aggregate budget.
Keep provider sessions and credentials private to trusted adapters. Never
borrow an interactive transaction, cursor, mutable connection settings or
verifier channel. Isolate capacity, queues, timeouts and cancellation.
Share only compatible observations under the rules above. Detaching one
reader must neither cancel another reader's work nor deliver to a revoked
reader. On expiry, cancellation, replacement or restart, stop new work,
discard late results, drain or fence outstanding work and verify cleanup
before reuse. Quarantine uncertain resources and continue charging them
against limits until reconciled. Recheck each reader at dispatch and
delivery, including queued results. Revocation wins a race with delivery.
Charge shared physical work once while enforcing each request's remaining
allowance independently.

Extend the existing minimized projection under ADR 0028. When the recipient
needs relationships but no identifying labels, substitute opaque aliases
scoped to the investigation, recipient and grant. Keep the mapping with
the trusted source. Preserve permitted equality and edges within that scope.
Use fresh aliases across scopes. Reject unknown, ambiguous, foreign or
expired references and revalidate the underlying object revision on use.
An alias grants no access. Exclude identifying free text, paths and
diagnostics, and withhold even the aliased graph if its shape or attributes
would disclose protected information. Invalidate mappings on revocation or
scope change and remove them at expiry. Keep mappings out of model input,
logs and exported views.

When older evidence is omitted from context, retain only permitted scoped
references and coverage indicators. Resolve them again under current
grants and freshness rules before use. An omitted body, summary or model
citation cannot supply a missing premise. Reuse the selected runtime's
context management and existing retention rules.

#### Explaining diagnostic cost

Record a bounded estimate before dispatch and compare it with observations
for the same attempt, dependency, units, workload and plan revision. Separate
queueing, active work and human decision time. A wait never extends any
authority, freshness or absolute time limit. Only an explicitly pausable
work budget may exclude time blocked solely on a human decision. Continue
charging concurrent work and bound the wait itself. Identify the measured critical
path, uncertainty, incomplete samples and deviations without attributing
causation from timing alone. Use the existing resource accounting and
audit boundaries. Neither an estimate nor a faster result changes policy.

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

**Account for competing claims.** Check and reserve against current
capacity in one host admission decision. Count pending reservations and
resources still held by retiring or unreachable workers. Overlapping
offers for a device and its parent pool draw on the same physical limit.
Bind each request identifier to the authenticated scope, logical operation
and exact contents. Reject conflicting reuse. Duplicate delivery retrieves
the recorded disposition under current access policy. It cannot mint a
new dispatch or charge. Expiry stops new work but cannot
establish that physical resources are free or a charge was cancelled.
Reconcile actual release and billing separately before reusing each
budget. Keep unresolved allocations visible and bounded.

### Local service replacement

A user may need new requests to reach a patched service while existing
sessions finish safely. Treat routing, custody of a live resource, the
default build on restart and retirement as separate decisions. A change
to one proves none of the others. [Application supervision](../application-supervision.md)
owns local process lifetime and provider capabilities. Control owns each
managed change through the [existing lifecycle](../action-lifecycle.md).
Register consequential routing, custody, retirement and restart changes as
`ManagedExternalEffect` before activation. Keep transport handles inside
the native adapter. A handler receives no Control grant. Neither a
provider nor a remote caller can relax the registered risk floor.
Compute may request replacement for an admitted workload. A local service
needs neither Compute nor a fleet coordinator.

**Choose a contract before starting.** Record the service, principal,
tenant, platform, exact source and successor artifacts, configuration,
schema and protocol versions, expected owner generation, affected
resources, maximum interruption and permitted fallback in the reviewed
plan. A provider declares which combinations it can enforce. Validate
both the transition and the period of coexistence, including reads and
writes of shared data. An incompatible writer stays disabled until every
reader can interpret its output. Refuse unknown combinations. Never
silently convert a continuity request into a disconnect.

| Requested behavior | What must be established |
| --- | --- |
| Defer or cold restart | Expose the reason, expected interruption, recovery path and any separately approved reconnect policy. |
| Bounded drain | Stop new admissions to the affected owner, finish admitted work and account for every outstanding obligation. On expiry abort if still safe, otherwise reconcile. Forced closure needs explicit prior authorization. |
| Preserve the listener | Retain the actual endpoint and pending queue under supervision or pass them to the verified successor. Test new arrivals throughout. Existing sessions still need their own disposition. |
| Continue a session | At a provider-defined safe point stop every old user, capture exact protocol progress and restore it under the new owner. Qualify plaintext and encrypted sessions separately. |
| Move related state | Include the full set of dependent resources in the decision below. State that cannot move safely must drain, remain under its existing owner or block the move. |

**Prepare without granting authority.** Serialize conflicting replacements
by service and resource generation. Bound concurrent generations, queues,
buffers, total overlap and cleanup time. Reserve recovery capacity before
warming the candidate. Authenticate the live processes, supervisor and
private channel, verify installed bytes and confinement, then recheck
identity, policy, lease and deadlines before each effect. A PID, path,
readiness reply or inherited descriptor alone proves none of these.
Prevent unintended descriptor inheritance, automatic respawn of a fenced
owner and joint termination of both generations by supervisor cleanup.
Verify readiness through a bounded probe before diverting work. Require
the supervisor to enforce inactivity for each resource until admission.
If isolation cannot prevent early use, refuse that mode.

**Change routing independently.** An authorized local rollout can select
a compatible handler at a request boundary while a single incumbent
retains response, storage and external effect authority. Pin each exchange
through completion and keep related exchanges together where required.
Bound each cohort by eligible scope, exposure, time and resources. Require
fresh independent evidence and approval for expansion. Pause on missing
evidence or regression. On revocation close affected admissions and
reconcile pending effects. Reverting routing affects future eligible work
only. A full traffic share never authorizes transfer or retirement.

**Transfer only what can be accounted for.** Close admission to the
affected group. Inventory aliases, queued descriptors, asynchronous I/O,
mappings, retained caches, locks, devices and both legs of a proxy where
applicable. Verify quiescence at the resource, including work already
queued outside the process. For each stream, bound and record unread
input, pending output, the write offset, half-close state, framing and
request progress. Preserve original deadlines. For multiplexed sessions,
also account for stream dependencies and shared flow control. Move the
connection as a unit unless independent transfer is proven safe.
A transport acknowledgement cannot establish application commit. Require
explicit enrollment before establishing a transferable encrypted session,
compatible protected implementations and independent peer checks.
Bind any TLS transfer to the verified endpoint and both builds. Refuse
untracked sessions. Protect partial records, unread plaintext and pending
protocol updates in transit and memory. Erase staged secrets on abort and
retire the old copy after transfer. Keep a drain-only path available when
explicitly authorized. Exclude payloads, secret state and credentials
from diagnostic and audit records.

Group resources that share exclusive use, failure or process-exit constraints.
Only disjoint groups with independently proven custody may progress in
parallel. Use one ownership decision for coupled resources only when the
provider can enforce it across all members. Otherwise require a reviewed
sequence with observable intermediate states, safe ordering, compensation
where possible and reconciliation per step. Reject any unsafe partial state.
Never label a sequence atomic.

**Exclude delayed effects.** A stopped process may have submitted a write
that a device, queue or remote service can still apply. Before admitting
a conflicting successor, prove completion or cancellation at the destination,
or require the destination to reject stale generations at application time.
Account separately for writes already applied but unacknowledged. Block
dependent work until their outcomes are known. A new lease, local timeout
or empty local queue cannot discharge those obligations.

**Resolve the point of no return.** Bind the provider's ownership decision
to the exact durable Control attempt, group and successor generation.
Cross Control's durable dispatch boundary before the external effect.
Record the expected and observed generations and the permitted recovery
path in the existing durable history. A crash between dispatch and
readback must leave sufficient evidence to reconcile or remain fenced.
The provider may irreversibly move custody during execution. Linura commits
the managed result only after independent verification.

| Evidence | Allowed response |
| --- | --- |
| Preparation refused, no transfer possible | Dispose of the candidate. Resume only with fresh authorization and proof that the incumbent still owns every required resource. |
| Decision may have occurred, acknowledgement missing, or owners disagree | Preserve the fence and mark the dispatched outcome indeterminate. Reobserve the same attempt, owner and service independently. Never reopen old handles or repeat the effect on timeout. |
| Successor holds custody | Verify actual service through an independent client, resource ownership and exclusion of old users. Reconcile pending writes. A failed successor needs separately authorized recovery. |
| Custody cannot be proved after loss of a worker or supervisor | Isolate both generations. Require verified exclusion before cold recovery from durable state. If exclusion or consistency cannot be established, keep the service blocked and expose local recovery. |

For example, if a new worker owns a connection but the old worker still
holds its write lock, neither may serve that coupled operation. Record
each observed owner, keep conflicting access closed and verify each
remaining step under fresh authority. If approval expires after transfer,
the new owner may have custody without permission to serve. Revocation
cannot transfer custody back. If Control committed but subsequent
reconciliation failed, repeat observation and reconciliation only.

Verify the running generation separately from the configured restart
target. Before accepting incompatible writes, prove that every allowed
restart path can read the resulting state or block that path durably.
Changing the restart default requires its own reviewed effect and readback.
Retire old code and resources only after outstanding references, retries
and recovery obligations have a verified disposition. A downgrade needs
fresh authorization and a tested reverse migration or compatible restore.
No historical approval, record or checkpoint recreates a live grant.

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
- Replay the same diagnostic specification against complete, contradictory,
  stale and partial fixtures with and without a model. Match deterministic
  facts and stop reasons. Try a valid reference to an unrelated field, a
  foreign alias, a revoked reader during shared collection and an effect
  advertised as inspection. Require no false fact, unauthorized delivery,
  interference with the remaining reader or effect dispatch.
- Measure query latency, provider calls, critical-path wait, peak memory,
  CPU and I/O, deadline/cancellation behavior and worst-case bounds on
  supported hosts; compare against the existing bounded baseline.
- Prove an unavailable, malformed, compromised or stale advisory engine
  cannot create authority, weaken a bound or block ordinary local recovery.
- Inject oversubscription, host spoofing, stale offer or grant, duplicate
  attempts, partition, coordinator/host restart, lease expiry, cancellation,
  corrupt artifacts, partial checkpoint, unauthorized transfer, budget or
  tenant escape, ambiguous completion and orphaned-resource recovery.
- Race two admissions against overlapping capacity and cancel one during
  dispatch. Delay a write beyond lease expiry. Verify actual resource
  release, absence of duplicated charges, stale writer exclusion and
  preservation of recovery capacity through restart.
- For a proposed service mode, test loss of permission between preparation,
  transfer and first use, mixed ownership after partial transfer, a blocked
  stream on a shared connection and a stale restart target. Verify client
  progress and authoritative effects independently of supervisor health.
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
