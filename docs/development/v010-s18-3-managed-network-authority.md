# S18-3 — add managed network authority semantics

**Status:** Candidate review and denial are implemented. The PR records exact-source qualification and independent review status.
**Milestone:** v0.10.0 / S18-3.
**Profile:** `arch-hyprland-v1` (development).
**Stacked review base:** S18-2 / PR #268, source `94b6b9924ddaf43c6689cd20b2675541243b5703` (until S18-2 is integrated).

## Ownership and dependencies

Depends on S18-1 and the exact typed NetworkManager identities from S18-2. The review diff is stacked on PR #268 to prevent copying or reintroducing its core identity implementation. The authoritative WIP remains the development reference, not a direct merge target.

Authoritative WIP sources:
- [S18 Phase 1](../workstreams/v010-s18-network-phase1.md), [ten-part implementation decomposition](../workstreams/v010-s18-pr-decomposition.md), [machine-checked plan](../../contracts/v010-s18-pr-decomposition.toml).
- [NetworkManager ADR 0055](../adr/0055-s18-networkmanager-authority.md), [inactive design](../../contracts/v010-s18-design.toml).
- [S18 qualification](../qualification/v0.10.0-s18.md), [security dossier](../qualification/v0.10.0-s18-security.md).

## Control and policy

Control classifies the nine inactive operations in `contracts/operation-semantics.toml` as managed effects. Active scan has a UserState minimum. The deterministic planner raises actual changes to at least SystemMutation. Profile deletion requires Destructive, and the other seven operations require at least SecuritySensitive. No candidate has a registry descriptor.

The read-only assessment in `crates/linura-control/src/network_authority.rs` validates the transport principal separately from human actor provenance. It reconstructs the deterministic plan using the exact native evidence ID, capability, resource, operation-specific field and typed current value. Control applies the trusted risk floor and requires a blocked canonical policy decision. A policy change to allow or require approval invalidates this assessment. No-change returns a refusal only after source, lineage and policy checks. A request to create or update a profile cannot carry opaque settings or credentials.

The retained review binds the canonical policy digest, original monotonic observation, timestamped envelope digests, exact target, requested change and impact. Revalidation checks the original lifetime again and requires newer samples with unchanged material facts. Reusing an interface name, profile path, or source owner cannot substitute for the full epoch, kernel link, settings revision and activation identity. The assessment cannot be converted into a trusted approval, durable candidate, native grant or receipt.

## Availability and independent verification

Protected impact review bounds both default-route families and DNS counts. It retains separate before and expected fingerprints for IPv4, IPv6, DNS and links including VPN membership. Equal counts cannot mask a changed resolver or route. Remote control loss is refused. Disruptive changes require reviewed offline recovery even when route counts are zero. Profile deletion also requires exclusive ownership. A preview cannot establish these facts by itself. Feature-specific Control code must collect them independently before registration. Unknown ownership, stale facts or an unavailable control path cannot be repaired by a GUI timer.

| Candidate | Independent evidence needed after a dispatch |
|---|---|
| Scan | A later LastScan on the same attested Wi-Fi device indicates progress only. It cannot attribute a scan to the request. |
| Networking and Wi-Fi flags | A newer native manager sample must match the exact requested flag and expected effective paths. Wi-Fi also needs hardware availability. |
| Saved activation | The new active object must show activated state, exact device and profile revision, matching saved settings and effective paths. No inference of Internet reachability is made. |
| Join | Also require independently proven association with the selected network and protected credential flow. |
| Deactivation and deletion | Prove absence of the exact prior activation or profile through a complete current inventory. Disappearance, an unavailable provider or a failed lookup alone is ambiguous. Verify the remaining effective paths. |
| Create and update | Prove the requested typed settings, profile identity, resulting revision and effective paths. Require atomic per-profile revision enforcement or refuse. |

The evidence comparisons in `network_authority/evidence.rs` cover scan progress, manager state and saved activation. They are non-authorizing and do not resolve a transaction. Native execution, complete association and inventory verification, protected profile inputs and live recovery are separate S18-4 through S18-8 gates.

## Durable boundary and recovery

The managed route and direct `DurableAuthorityControl` candidate path reject reserved network fields even under a substituted provider. The transient route also rejects reserved operation IDs before audit reservation or dispatch. Existing authenticated prepare, single-use handoff, verification, graph/provenance commit and audit stay in the inherited transaction store. No live network transaction or second journal is introduced.

The SQLite process-loss fixture exercises prepare, handoff, ambiguous observation, verification and commit using test-only authority material. Restart cannot dispatch a prepared record on its own. Indeterminate and recovery-blocked states allow observation only. A verified record retains its original commit material. Terminal records never replay. Any repair needs a separate reviewed request. These storage tests make no native or hardware claim.

## Acceptance

- Requirements R18-AUTH-01, R18-AUTH-02 and R18-REC-01.
- Adversarial cases T03, T05, T08, T09, T10, T12–T15, T18–T21, T24–T26 and T29.
- Require the repository gate, canonical CI, Security, CodeQL and every applicable exact-head route, including durability, ENOSPC and v0.6 managed lifecycle.
- Independent authority and recovery review remains mandatory before registration. S18-2 acceptance precedes integration. Live daemon, protected input and physical qualification belong to the subsequent phases.

Historical PR head `feat/v010-s19-1-bluez-observation` is retained for GitHub continuity; its old version is archived as `archive/pre-s18-rebuild-20261101-pr-269`.
