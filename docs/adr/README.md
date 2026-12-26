# Architecture Decision Records

Accepted ADRs are append-only historical decisions. A changed decision is superseded by a new ADR rather than silently rewriting the original record.

## Governance

- ADR filenames use a unique four-digit identifier: `NNNN-short-title.md`.
- The leading ADR number in the document heading must match the filename identifier.
- Every ADR file must appear exactly once in this index, and every index entry must resolve to an ADR file.
- Accepted decisions remain historical records. Material changes are recorded by a later ADR that explicitly supersedes or refines the earlier decision.
- Status values are case-insensitive but must be one of: `Proposed`, `Accepted`, `Superseded`, `Deprecated`, or `Rejected`.
- New ADR identifiers are monotonically allocated from the next unused number. Reusing an existing identifier is forbidden.

### Historical identifier normalization

On 2026-09-06, three previously accepted files that collided with already-used identifiers were renumbered without changing their decisions:

- repository-owned development/system-proof pipeline: `0012` → `0022`;
- build-once/promote-exact-bytes: `0013` → `0023`;
- native break-glass recovery: `0014` → `0024`.

This repairs the ledger identity while preserving the historical decision text. Future changes to those decisions must use new ADRs rather than another renumbering.

## ADR ledger

- [0001 — Rust 2024 for core/control processes](0001-rust-core.md)
- [0002 — No privileged monolithic daemon](0002-no-root-monolith.md)
- [0003 — Start with one explicit Arch/Hyprland profile](0003-platform-profile-first.md)
- [0004 — D-Bus local boundary; remote gateway later](0004-local-dbus.md)
- [0005 — No unsandboxed third-party plugins in control processes](0005-plugin-isolation.md)
- [0006 — Linura umbrella; authority/intelligence separation](0006-linura-umbrella.md)
- [0007 — Approved structured intent is durable source](0007-intent-is-durable-source.md)
- [0008 — System graph and semantic provenance are core](0008-system-graph-and-semantic-provenance.md)
- [0009 — Agent-native does not mean agent-dependent](0009-agent-native-not-agent-dependent.md)
- [0010 — Constrained derived UI](0010-constrained-derived-ui.md)
- [0011 — One Linura namespace](0011-one-linura-namespace.md)
- [0012 — Canonical trustworthy mutation lifecycle](0012-canonical-mutation-lifecycle.md)
- [0013 — Reusable setups and local-first Linura Library](0013-reusable-setups-library.md)
- [0014 — Version-scoped release contracts and machine-readable evidence](0014-release-contracts-and-evidence.md)
- [0015 — Isolated and independently reproducible release builds](0015-isolated-reproducible-release-build.md)
- [0016 — Machine classes and portable profile semantics](0016-machine-classes-portable-profiles.md)
- [0017 — Bounded probes and control-plane-owned context queries](0017-bounded-probes-context-query.md)
- [0018 — Canonical plan-review authority and exact approval binding](0018-canonical-plan-review-authority.md)
- [0019 — Durable authority transactions with SQLite/WAL persistence](0019-durable-authority-transaction-store.md)
- [0020 — Durable mutation authority is sealed across Control and persistence](0020-sealed-durable-mutation-authority.md)
- [0021 — v0.5 qualifies an isolated executor and pure verifier before lifecycle integration](0021-v0.5-isolated-executor-verifier-qualification.md)
- [0022 — Repository-owned development and system-proof pipeline](0022-repository-owned-development-pipeline.md)
- [0023 — Build once, promote exact release bytes](0023-build-once-promote-exact-bytes.md)
- [0024 — Native break-glass recovery is an invariant](0024-native-break-glass-recovery.md)
- [0025 — Component maturity and milestone activation are explicit contracts](0025-component-maturity-and-milestone-activation.md)
- [0026 — Bounded v0.6 managed mutation authority and Authority1 boundary](0026-bounded-v0.6-managed-mutation-authority.md)
- [0027 — Protected release handoff automation](0027-protected-release-handoff-automation.md)
- [0028 — Proposal-only agent interpretation](0028-proposal-only-agent-interpretation.md)
- [0029 — v0.9 First Boot qualification environment and provisioning boundary](0029-v09-first-boot-reference-and-provisioning-boundary.md)
- [0030 — Qualify Arch/Hyprland as the first interactive PlatformProfile in v0.10](0030-v010-first-interactive-platform-profile.md)
- [0031 — v0.10 uses many interfaces over one machine model and one authority path](0031-v010-many-interfaces-one-authority-path.md)
- [0032 — Classify operations before authority and apply control proportional to consequence](0032-classify-operations-before-authority.md)
- [0033 — v0.10 requires a complete Experimental workstation product boundary](0033-v010-complete-workstation-product-boundary.md)
- [0034 — Approve private qualification-evidence publication as a separate authority boundary](0034-private-qualification-evidence-publication.md)
- [0035 — Isolate media admission from R2 credentials and validate retained approval provenance](0035-isolate-media-admission-from-r2-credentials.md)
- [0036 — Bind qualification execution to versioned immutable envelopes](0036-qualification-execution-envelopes.md)
- [0037 — Accept qualification evidence only through envelope-bound independent verification](0037-envelope-bound-qualification-evidence.md)
- [0038 — Derive qualification acceptance semantically and upload only sealed evidence](0038-semantic-verification-and-sealed-evidence-upload.md)
- [0039 — Isolate qualification publication under an independent GitHub App](0039-external-qualification-publisher.md)
- [0040 — Centralize PR qualification routing and exact-head gate admission](0040-applicable-qualification-summary.md)
- [0041 — Explicit activation of independent applicable qualification](0041-applicable-qualification-activation.md)
- [0042 — S17 binds session security and power to one managed authority path](0042-s17-session-security-and-power-authority.md)
- [0043 — Separate lightweight development from dedicated qualification storage](0043-dedicated-development-and-qualification-storage.md)
- [0044 — Explicit native development preparation across Ubuntu and Arch](0044-explicit-native-development-preparation.md)
- [0045 — S21 device effects share trusted Control authority and verified recovery](0045-s21-workstation-device-authority.md)
- [0046 — Independent original display protection](0046-independent-original-display-protection.md)
- [0047 — Original display restoration is a fresh managed effect](0047-original-display-restoration.md)
- [0048 — Authorize display terminal finalization separately](0048-qualified-display-terminal-finalization.md)
- [0049 — Separate implementation acceptance from deferred workstation qualification](0049-implementation-and-deferred-workstation-qualification.md)
- [0050 — Compose display qualification inside supervised Authority](0050-exact-source-display-qualification-composition.md)
- [0051 — Account for namespace-local loopback broadcasts on stock Arch](0051-stock-display-event-continuity.md)
- [0052 — Restore supervised surfaces on a continuously locked compositor](0052-supervised-lock-surfaces.md)
- [0053 — Authenticated user-session execution preserves original OS authority](0053-authenticated-user-session-execution.md)
- [0054 — Bind disposable guest SSH to a private QEMU serial channel](0054-disposable-guest-ssh.md)
- [0055 — S18 NetworkManager authority and network recovery](0055-s18-networkmanager-authority.md)

**S18-1 architecture review:** ADR 0055 remains proposed; its [contract-first acceptance boundary](../development/v010-s18-1-network-architecture-contracts.md) and [inactive NetworkManager design](../../contracts/v010-s18-design.toml) govern the architecture review in PR #267. Native identity implementation and passive observation belong to S18-2 / PR #268. Neither an ADR index entry nor a passing contract test activates network changes, supersedes Control, or establishes Q11 physical evidence.
