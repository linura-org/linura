# Architecture

Linura separates **experience**, **intelligence**, and **authority**. Only the authority plane can cause trusted system effects, and no transport, model, UI or executor is allowed to become a parallel source of policy or machine truth.

## Current authority process and trust boundaries

The current v0.9.0 release inherits the deliberately narrow v0.6 managed-effect authority path while adding later durable Library, proposal-only agent interpretation and First Boot/reference-environment layers. The public mutation authority remains narrow rather than becoming a generic Linux mutation API. Two deliberately different local D-Bus roles remain relevant.

`Control1` remains the non-privileged planning/query lineage hosted by `linurad`. The first real managed external effect enters through a separate Experimental `Authority1` system-bus boundary hosted by `linura-authorityd`.

```text
                           local machine

 ordinary client / approved human caller
                 │
                 │ org.linura.Authority1
                 │ authenticated system-bus sender
                 ▼
       ┌──────────────────────────────┐
       │         linura-dbus          │
       │ Authority1 transport adapter │
       │ caller binding + Polkit      │
       └──────────────┬───────────────┘
                      │ human approval for exact request
                      ▼
       ┌──────────────────────────────┐
       │      linura-authorityd       │
       │ unprivileged composition     │
       │ dedicated linura-authority   │
       │ service identity             │
       ├──────────────────────────────┤
       │ linura-control               │
       │ ManagedLifecycleControl      │
       │ durable authority/recovery   │
       │ SQLite/WAL + integrity       │
       │ authoritative observation    │
       └──────────────┬───────────────┘
                      │ exact one-shot managed handoff
                      │ separately authorized as service identity
                      ▼
       ┌──────────────────────────────┐
       │ linura-executor-systemd      │
       │ separately hardened root     │
       │ bounded native effect only   │
       └──────────────┬───────────────┘
                      │ StartUnit / StopUnit
                      ▼
                    systemd
                      │
                      │ fresh native observation
                      ▼
       ┌──────────────────────────────┐
       │ independent verification     │
       │ SystemdObserver + verifier   │
       │ no executor receipt as truth │
       └──────────────┬───────────────┘
                      │ verified postcondition
                      ▼
              commit → audit → reconcile
```

The original human Polkit decision and the executor's service-identity authorization are separate trust decisions. Passing human approval does not create an executor credential. Transaction IDs and digests correlate and bind evidence but are not bearer authority.

The currently supported managed external effect remains the bounded v0.6 convergence of canonical `linura-managed-*.service` units to exactly `active` or `inactive`. v0.7–v0.9 broaden surrounding deterministic product infrastructure, not this mutation authority. `Authority1` is not a generic apply/systemd/root-RPC surface. See [ADR 0026](adr/0026-bounded-v0.6-managed-mutation-authority.md).

### Non-mutating Control1 lineage

`linurad` remains an unprivileged local control service for the established planning/query surface. In particular, v0.6 does not silently turn `Control1` plan preview into a privileged mutation API.

```text
CLI / SDK / local client
          │
          │ versioned non-privileged protocol
          ▼
       linurad
          │
 authoritative observation
          │
 deterministic planning
          │
 policy/review projections
          ▼
 non-executable result
```

The Authority1 runtime and the Control1 client surface share inward domain/control components where appropriate, but their transport and privilege claims remain explicit.

## Experience/intelligence topology and current maturity

### S17 native session adapter boundary (implemented; Level A native-qualified)

`linura-linux-session` is the concrete shared native-owner adapter for the
trusted authority and narrow session-executor composition roots. It owns
bounded system-bus mechanisms and supervised invocation attestation; canonical
planning, policy, approved-request retention and recovery stay in Control.
It cannot be imported by the public SDK, agent, UI or semantic domain crates.
The dependency allowlist and adversarial alias/target/workspace tests enforce
that boundary. Component tests alone cannot qualify S17 native behavior. The
[exact-source Level A native run](https://github.com/linura-org/linura/actions/runs/40141305916)
on implementation SHA `a99511d5bd22afa5dcf7878a3fb9e0feca74c87f`
exercised scoped native authentication, suspend and terminating transitions,
including retained recovery. Complete S17 acceptance, interactive/physical
Q11 evidence and release support remain separate requirements.

The native locker registers a process-scoped official Polkit agent for the
actual compositor peer / graphical-session leader, not the general desktop
agent. Control independently binds that process's UID and start generation to
the exact active session. The locker's separate supervised service cgroup is
never misrepresented as the graphical login. No native policy default is
relaxed to accommodate the service topology. A Polkit authorization shortcut cannot
substitute for the native owner's fresh purpose-bound authentication proof.
See [Polkit's agent selection implementation](https://github.com/polkit-org/polkit/blob/master/src/polkitbackend/polkitbackendinteractiveauthority.c).

Linura's target experience includes First Boot, Agent UI, a local Library, Control Center and Shell. Their architectural position remains outside privileged execution authority:

```text
 First Boot   Agent UI   Library   Control Center   Shell   CLI/SDK
     │           │         │            │             │       │
     └───────────┴─────────┴────────────┴─────────────┴───────┘
                                 │
                      typed Linura protocols
                                 │
                         Control/authority plane
```

Presence in this topology does **not** make every surface equally mature. `contracts/components.toml` is the source of truth:

- `linura-firstboot` is integrated Experimental and shipped in v0.9.0 for the bounded reference environment;
- `linura-agent-runtime` is integrated Experimental from v0.8.0 and remains proposal-only with no mutation authority;
- the local Linura Library/durable intent lifecycle is integrated from v0.7.0;
- `linura-shell` is integrated Experimental in v0.10 as one supervised Quickshell host with a bounded first-party Control Center panel; this implementation state is not a release-support promotion;
- the standalone `linura-control-center` and `linura-agent-ui` applications remain roadmap scaffolds until separately implemented;
- broad managed workstation configuration and support promotion remain v0.10+ work.

The current graphical layering is:

```text
Hyprland / Wayland
        │
Quickshell + Qt Quick/QML presentation
        │
Linura QML UI Component SDK
        │
first-party shell surfaces
        │
org.linura.ShellBridge / typed Linura protocols
        │
Rust Control / authority plane
```

The UI component SDK owns visual and interaction consistency only. It cannot become a second provider, policy, approval or execution plane.

See [ADR 0025](adr/0025-component-maturity-and-milestone-activation.md).

Agent/model processes always remain outside the authority plane. They may eventually read scoped context and emit structured `IntentProposal` objects; they do not receive privileged executor handles. Model output is untrusted proposal data and cannot bypass the canonical lifecycle.

The Linura Library is outside execution authority: loading or synchronizing a declarative artifact cannot mutate the machine until Control validates/adopts it through the normal planning and authority path.

## Operation classification before authority path

Linura does not treat every interaction as a managed mutation, and it does not let a UI/provider choose a weaker path for convenience. Before authority/execution selection, a registered typed operation is classified under [ADR 0032](adr/0032-classify-operations-before-authority.md) and `contracts/operation-semantics.toml` as one of:

- `ExperienceEphemeral` — non-authoritative experience/session navigation;
- `AuthoritativeQuery` — read-only observation/query;
- `LinuraOwnedState` — typed local Linura durable state with no external Linux effect;
- `TransientExternalEffect` — Control-mediated, unprivileged, at-most-`UserState` external effect with bounded verify/audit semantics;
- `ManagedExternalEffect` — durable/consequential/privileged/ambiguity-sensitive external effect using the full managed lifecycle.

`OperationClass` is orthogonal to `RiskClass`. Trusted operation registration plus Control own the routing decision; clients, agents and providers cannot self-declare a weaker class. A transient effect that requires privilege, trusted risk above `UserState`, durable ambiguity recovery or stronger semantics is promoted to `ManagedExternalEffect` or remains unsupported.

The complete eleven-stage path below applies to `ManagedExternalEffect`. It is a semantic trust contract, not a requirement for eleven user prompts, processes, IPC calls or model/network interactions. Implementations may compose stages efficiently while preserving mandatory durable/security boundaries.

## Canonical managed-mutation data flow

A successful managed mutation follows exactly:

```text
request / intent
      │
      ▼
 authoritative observe
      │
      ▼
 deterministic plan
      │
      ▼
    validate
      │
      ▼
   authorize
      │
      ▼
 durable prepare
      │
      ▼
 bounded execute
      │
      ▼
 fresh independent verify
      │
      ▼
    commit
      │
      ▼
     audit
      │
      ▼
  reconcile
```

The successful path cannot skip or reorder stages. Denial/failure may stop earlier; indeterminate execution enters durable recovery rather than replay. See [ADR 0012](adr/0012-canonical-mutation-lifecycle.md) and [Action lifecycle](action-lifecycle.md).

For the broader target product, semantic composition remains:

```text
Conversation / API / saved Setup / imported Profile
                    │
                    ▼
             Intent / adoption
                    │
              requirements
                    │
                    ▼
            Capability Solver
              │            │
        dependencies     conflicts
              └──────┬─────┘
                     ▼
              Desired State
                     │
             Observed State
                     │
                     ▼
                    Diff
                     │
                     ▼
                    Plan
                     │
              policy/approval
                     │
                     ▼
           canonical lifecycle
                     │
                     ▼
            Provenance + Audit
                     │
              System Graph
```

Saved setup/profile adoption does not enter below intent/planning and is never an executor replay mechanism.

## Context acquisition and query plane

Linura must answer increasingly broad semantic questions without turning D-Bus, shell calls or any other transport into its model of the machine. The observation side therefore follows a separate transport-neutral flow:

```text
Semantic context query
        │
        ▼
query planning/orchestration
        │
        ▼
   bounded probes
        │
   ┌────┼───────────────┬─────────────┐
   ▼    ▼               ▼             ▼
systemd hardware     containers     storage/...
provider provider      provider       provider
   │    │               │             │
 D-Bus sysfs/...   socket/API/...   native/...
   └────┴───────────────┴─────────────┘
        │
        ▼
 ObservationEnvelope
        │
        ▼
ObservationCoordinator
        │
        ▼
    System Graph
        │
        ▼
 Context Projection
    │            │
 planner       future agent/RAG
```

A **probe** is one bounded provider-backed acquisition attempt. A **context query** may require one or many probes. A future query runtime may own deadlines, cancellation, bounded concurrency/fan-out, retries, query coalescing, cache/freshness policy, backpressure, partial-result semantics and aggregate resource budgets.

This query plane is not a second authority plane and does not add a stage to the managed-mutation lifecycle. When planning, policy or verification requires current machine truth, the required authoritative observation/freshness contract still applies.

D-Bus has permitted adapter roles, not semantic ownership:

- local Linura client/control transport;
- the v0.6 `Authority1` system-bus transport/caller-authorization boundary;
- provider/internal transport to upstream Linux services such as systemd.

D-Bus object paths, interfaces, signals, Unix file descriptors and wire values remain adapter details. `linura-dbus` must delegate planning, policy, persistence and recovery semantics inward rather than owning them.

Cached observations, context projections and retrieval/RAG may improve efficiency or reasoning, but they do not become current machine truth merely by being available. Retrieval cannot manufacture observed state or grant authority.

## Adaptive execution and compute boundary (post-v1 strategic)

[ADR 0056](adr/0056-adaptive-compute-and-execution-boundary.md) defines the proposed ownership and qualification boundary for adaptive execution. Linura owns local machine truth, resource admission, policy, execution identity, the native effect lifecycle and independent verification. It does not own a second general computation scheduler or incremental-execution engine.

The context query plane may refine provider/resource dependency tracking, scoped observation and invalidation of derived projections and plans, and resource/deadline-aware probe prioritization. These optimizations must preserve authoritative observation validity, exact review binding and fresh independent verification. Missing dependencies or uncertain freshness require conservative re-observation. Provisional read-only work is bounded and cancellable; an effect must follow its registered operation class.

For [diagnostic investigations](adr/0056-adaptive-compute-and-execution-boundary.md#diagnostic-investigations), domains describe questions and evidence requirements. Control evaluates admitted queries and returns scoped findings through the existing observation and [Explain](explainability.md) paths. Clients present available questions and distinguish observed facts from hypotheses. A deterministic local investigation must remain useful with every model disconnected.

A future optional `linura-compute` subsystem owns workload and placement contracts, host offers, attempt/lease/fencing and transport/recovery semantics. An optional qualified Evolunor adapter may propose generic DAG readiness, incremental computation, critical-path scheduling and resource allocation; the proposal grants no native authority. Compute translates eligible placements into typed Control requests; each participating host independently admits/enforces/verifies its local allocation and effects. Portable isolated execution may use linura-substrate where qualified. Explicit placement or safe deferral remains possible without a scheduling engine; ordinary local Linura operation and recovery never depend on Compute, Evolunor, a model or cloud.

For [local service replacement](adr/0056-adaptive-compute-and-execution-boundary.md#local-service-replacement), supervision manages process lifetime and native adapters handle operating-system resources. Control independently authorizes and verifies changes to routing, resource ownership, restart selection and retirement. An application defines its safe points and state compatibility. These responsibilities remain local even when a remote scheduler suggests a transition.

This is a future architecture boundary, not a deployed runtime, a dependency on Evolunor's development branches, a new machine class or a milestone-support claim.

## Layering

The practical dependency boundary is encoded in `contracts/layering.toml`; prose is explanatory and must not override that machine contract.

Key ownership rules are:

1. `linura-core`: stable IDs and semantic domain primitives.
2. `linura-intent`: typed intent/setup semantics.
3. `linura-graph`: causal/dependency/conflict/ownership graph.
4. `linura-capability-sdk`: declarative capability/composition contracts.
5. `linura-planner`: deterministic desired-state/reconciliation planning.
6. `linura-provenance`: semantic why-chain primitives.
7. `linura-policy`: risk, policy and approval requirements.
8. `linura-protocol` / `linura-sdk`: non-privileged versioned client contracts/facade.
9. `linura-observation`: canonical authoritative observation envelope/freshness semantics.
10. `linura-observation-control`: provider-neutral authoritative observation coordination.
11. `linura-linux-observation`: concrete narrow Linux observation adapters/probes; no cross-provider compatibility aggregation.
12. `linura-hardware`: QualificationEnvironment/hardware evidence plus provider-neutral PlatformProfile contracts and single-fact compatibility rules over canonical observations; `linura-control` owns cross-fact aggregation and final compatibility outcomes; no observation or support-promotion authority.
13. `linura-provider-sdk`: provider/executor correlation contracts without policy ownership.
14. `linura-transaction` + persistence adapters: durable authority identity/state and storage.
15. `linura-control`: canonical policy/query orchestration and managed-lifecycle authority.
16. `linura-dbus`: local/system-bus transport adapter, caller binding and Authority1 Polkit boundary.
17. process composition roots such as `linurad` and `linura-authorityd`.
18. narrow privileged executors.
19. non-privileged clients/future experience applications.

Dependencies point inward. UI, Library adapters and agents do not import privileged/provider implementations. Semantic/planning crates do not import transport libraries or concrete Linux providers. `linura-control` does not depend directly on concrete SQLite or systemd adapters; composition roots wire those ports to concrete implementations.

The v0.6 `linura-authorityd` runtime is therefore a composition boundary, not a new semantic layer. Its `main.rs` is intentionally small; its runtime/systemd adapter modules wire inward Control contracts to concrete observation/persistence/executor infrastructure.

## Persistence boundary

The v0.6 authority path has real local durable SQLite/WAL state for authority transactions, request identity/binding, recovery and audit/integrity evidence. That database is authoritative for Linura's durable control records, **not** for current Linux machine state.

Observed Linux state is re-derived from authoritative providers whenever truth matters for planning, verification or recovery. Storage cannot make a desired postcondition true merely because a transaction row says execution occurred.

Durable intent/setup/profile Library state is already integrated from v0.7. Broader graph/desired-state/provenance/reconciliation persistence continues to evolve by milestone; current Linux machine truth remains provider-observed rather than inferred from persistence.

Portable export/import remains separate from authority-state backup. Portable artifacts preserve reusable declarative meaning; authority-state backup preserves local operational/evidence records; filesystem snapshots preserve exact machine recovery state.

## Architectural sources of truth

When prose and implementation appear to disagree, resolve the disagreement rather than choosing whichever source is convenient:

- architecture decisions: `docs/adr/`;
- dependency direction: `contracts/layering.toml`;
- operation semantics / proportional authority: `contracts/operation-semantics.toml` plus ADR 0032;
- API stability: `contracts/stability.toml`;
- component maturity/activation/packaging: `contracts/components.toml`;
- milestone sequence and claim boundaries: `contracts/roadmap.toml` plus `docs/milestones/`;
- exact D-Bus ABI: `interfaces/dbus/*.xml` plus live introspection tests;
- release evidence: release contracts and exact-source qualification workflows.
