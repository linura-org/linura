# Enterprise and fleet architecture

Enterprise features extend the local control model; they do not replace it. A standalone machine must remain fully manageable without a SaaS control plane.

## Future topology

```text
                 Enterprise control plane (optional)
        policy / inventory / rollout / audit collection
                          |
                    mutually-authenticated
                       fleet gateway
                          |
            +-------------+-------------+
            |                           |
         machine A                    machine B
     local Linura API           local Linura API
            |                           |
      providers/executors          providers/executors
```

## Enterprise capabilities

- device enrollment and machine identity;
- organization/device/user policy layers;
- RBAC/ABAC and scoped service identities;
- desired-state policies and drift reporting;
- staged/canary rollouts and maintenance windows;
- approval workflows for high-risk actions;
- inventory and support matrix reporting;
- audit export to SIEM/object storage;
- compliance evidence views;
- offline-tolerant policy cache with bounded validity;
- revocation and break-glass procedures;
- remote diagnostics with explicit user/admin policy;
- update rings and rollback coordination.

### Fleet coordination and local traffic

A fleet ring selects eligible machines. Each host separately controls [local service replacement](adr/0056-adaptive-compute-and-execution-boundary.md#local-service-replacement). Track verified exposure and unknown exposure separately. Charge unreachable hosts and unresolved attempts against the worst permitted disruption in each affected failure domain. Count old sessions still serving vulnerable code. Before expanding, recheck the cohort revision and current headroom across overlapping rings. A stale approval cannot expand a newer wave. Pause expansion on stale inventory, lost contact or incomplete verification. Reconcile each host's original attempt on reconnect before issuing further changes. Local recovery remains available offline.

## Optional compute pools

A compute pool is not the fleet authority service or a new machine class. Under [ADR 0056](adr/0056-adaptive-compute-and-execution-boundary.md), an optional workload coordinator may discover scoped host offers, translate placement proposals, transfer authorized inputs/results and reconcile attempt/lease state. Local Control separately admits and enforces resources and effects; general scheduling/optimization is an optional qualified Evolunor integration, not a parallel enterprise scheduler. Partition, tenant separation, charge/budget authorization and local break-glass recovery must be independently qualified. Remote availability or a remote result receipt never establishes local machine truth.

## Non-negotiable properties

- Remote authority is explicit and revocable.
- A cloud outage cannot brick local management.
- Remote requests traverse the same local policy/action/verification path as local requests.
- Fleet services never receive a generic remote shell as the normal management primitive.
- Tenant/organization boundaries apply to control metadata if a hosted control plane is introduced.
- Enterprise connectors/exporters are optional providers/sinks, never the local system source of truth.

## Not in v0.1

No remote listener, fleet enrollment, or central SaaS dependency should enter the first release. The local security and audit semantics must be stable first.
