# S18-2 — native NetworkManager identities and observation

**Status:** Native read-only implementation hardened; exact-source regression and real-NM Level A qualification pending. New capability support remains degraded.
**Milestone:** v0.10.0 / S18-2.
**Profile:** `arch-hyprland-v1`.
**Review base:** PR #267. The WIP branch is a development reference only.

## Ownership and dependencies

The S18-1 architecture and security contract precedes this implementation. S18-2 owns canonical Rust native network identity types and exact-source passive NetworkManager observation. Review this commit against #267. The frozen WIP tree records extraction history.

Architecture: [ADR 0055](../adr/0055-s18-networkmanager-authority.md), [S18 contract-first decomposition](../workstreams/v010-s18-pr-decomposition.md), [inactive operation design](../../contracts/v010-s18-design.toml), [native qualification](../qualification/v0.10.0-s18.md), [adversarial dossier](../qualification/v0.10.0-s18-security.md).

## Files and present implementation

- `crates/linura-core/src/network_identity.rs`: typed boot, bus, daemon, link, access point, profile revision and activation identities.
- `crates/linura-core/src/lib.rs`: additive identity exports.
- `crates/linura-linux-observation/src/lib.rs`: retains the existing manager/device resources while adding separately flagged read-only Wi-Fi, AP, profile, active-connection and IP configuration capabilities. Source reads additionally require exact kernel-boot, system-bus instance and unique NM owner epoch consistency.
- `crates/linura-linux-observation/src/networkmanager_native.rs`: uses the same original `NetworkManagerObserver` and Control observation envelope, with native read-only endpoint enumeration, bounded object rows, kernel namespace/ifindex correlation, re-observed membership, passive AP presence and security flags, saved-profile Settings.Connection.VersionId and GetSettings-based allowlisted SHA-256 projection, active-connection topology, IPv4/IPv6 address/route data and per-config resolver addresses.
- Existing manager/device, daemon, First Boot and CLI consumers retain the same observer and canonical observation envelope.
- The fixed system-bus endpoint, kernel peer, root NetworkManager unique owner and each reply sender are checked. The dedicated zbus reader caps authentication read-ahead at 4096 bytes, variable header fields at 4096 bytes and bodies at 64 KiB before frame allocation. All calls share the snapshot deadline. Health and platform selection both read typed manager properties from the authenticated owner under the same deadline, then recheck boot, bus and owner. Name ownership alone cannot establish responsiveness.
- In the initial user namespace the system bus listener must have UID 0. When the systemd user unit hides host IDs, the connected socket must instead identify the original listener as PID 1 in the initial PID namespace. This path requires the single unprivileged service UID mapping and unmapped peer IDs. Overflow IDs alone never establish trust. The adapter checks the kernel namespace links and UID map on the same pinned procfs mount. Missing evidence rejects the connection. NetworkManager's own unique bus owner must still resolve to UID 0.
- The socket rejects outgoing descriptors and incoming ancillary data during authentication and message reads. The kernel discards transferred descriptors before the adapter passes any bytes to the decoder.
- The observer holds the original sysfs link witness during the read and rechecks namespace, inode, index and native object. The generation comes from the verified sysfs ifindex node’s inode within the boot and network namespace. A software link can disappear and return while NetworkManager keeps its object path. That path is checked separately and never supplies the kernel generation. It reads the current thread’s network namespace from the kernel link on the pinned procfs mount before and after each link check. It rejects a different namespace family, a malformed or zero inode, a changed identity or missing evidence. The unit sandbox can deny following a namespace link even when reading the link itself is permitted. AP identifiers stay out of retained observations. The native inventory probe requires matching device, active connection and IP paths on a managed non-loopback link with an address.
- Recheck each device’s IPv4 and IPv6 assignments, including swaps that preserve the set of object paths. Validate the full AP, profile and activation membership before returning the resource list. For active connections with a saved profile, compare the UUID and the per-profile version across the observation.
- Refuse duplicate property names, profile sections or fields while decoding native dictionaries. Reject route destinations with host bits outside their prefix.

An inactive Wi-Fi Direct discovery object can lack a kernel link. Preserve its device resource only for the native P2P type, a bounded logical name and empty active and IP bindings. Report `kernel_link_attested=false` and omit ifindex, namespace and generation. These rows cannot satisfy platform selection, active device membership, IP ownership or recovery. A missing kernel witness on an ordinary adapter still fails the read.

Identity types are correlation, never independently attested OS facts, approvals, verified native snapshots, executor grants or mutation permits.

## Implementation and tests

- [x] Add typed boot/system-bus/unique NetworkManager owner epoch; device/AP/activation/profile revisions with nonzero generation, namespace/ifindex, strict aliases and checked inventory.
- [x] Add malformed/path substitution/reused interface and ifindex/owner swap/profile ABA/monotonic-age Rust identity unit tests (final exact-head CI still required).
- [x] Add exact-same-owner/boot/bus-instance read-only observation to the existing observer and retain the original manager/device aliases and Control-owned envelope.
- [x] Add separate typed/passive AP and Wi-Fi, saved-profile presence, active-connection, IPv4/IPv6 address, per-config DNS and route observation with duplicate-list and family/size denial tests.
- [x] Bound connection/authentication and per-D-Bus method timeouts, device/AP/connection/IP row inventories and post-read epoch checks.
- [x] Read GetSettings (which excludes credentials), verify native profile UUID, check the per-connection VersionId and profile flags across the read, and retain only a digest of a bounded normalized non-secret setting allowlist. A profile VersionId change rejects even a byte-identical settings ABA update. No raw nested settings are published.
- [x] Reject oversized D-Bus method body replies before decoding dynamic variants; bound section/field counts and test the zbus wire decoder's nesting limit with a small, deeply nested message. Bound the original transport's method and connection/authentication deadlines.
- [ ] Qualify the socket limits and malformed-provider, bus-restart and real NetworkManager cases in the source-pinned Level A guest. Run the passive smoke test there with `cargo test --locked -p linura-linux-observation native_networkmanager_passive_inventory -- --ignored`. No real-hardware or cross-provider network readiness claim.

The ignored test `native_stalled_daemon_is_unavailable` requires a disposable guest with a frozen NetworkManager process that still owns its bus name. It checks bounded health failure and denied observation with the same owner. The guest fixture must resume the service afterward.

The ignored test `native_owner_replacement_invalidates_prior_epoch` requires a disposable guest. The fixture waits for the observer to acquire the original epoch, then restarts only the guest NetworkManager service. The observer retains its bus connection, requires the same boot and bus with a different daemon owner, rejects the prior epoch and validates the new epoch. The observer itself has no service-management authority.

## Acceptance and explicit nonclaims

- [ ] Exact-head canonical CI, Security, CodeQL, targeted core/observation tests and native real NetworkManager Level A qualification passed.
- [ ] Regression, source/boot/owner/epoch, boundedness and v0.10 routing evidence accepted.
- [ ] Final architecture/security review and Codex findings resolved.

No runtime external effects, RequestScan, protected secrets, Polkit authorization, profile edits, privileged methods, hardware C/Q11 or release support are implemented or claimed by this read-only integration. The nine candidate operations remain inactive. The three new observation families deliberately advertise **Degraded**, never automatically Supported, pending their native byte-budget and exact-source qualification. **S18-2 is not yet complete or production-qualified.**

## Integration strategy

Keep this commit on the accepted S18-1 architecture. The historical branch name (S20) does not determine ownership. Requalify the exact source after any change to the parent or the observer. Preserve independent review of managed authority in #269 and protected credentials in #270.
