# ADR 0052 — Restore supervised surfaces on a continuously locked compositor

- Status: Proposed
- Refines: ADR 0042, ADR 0045 and ADR 0050
- Scope: the private exact-source display integration

## Problem

The compositor retains its lock after the Wayland client dies. The old
surfaces disappear. A fresh owner sees a locked compositor and has no proof
that it covers the outputs. Treating the compositor flag as such proof would
allow a foreign or abandoned lock to impersonate a supervised owner.

## Decision

Keep the original managed lock effect and the compositor's opaque fence in
force. The compositor retains the authenticated connection and a PID file
descriptor for that invocation. Only a managed lock that rendered on the
active outputs is eligible. Require connection destruction and positive
process exit independently. Revalidate the next connection against the root
supervisor, require the same UID and a different invocation, and check the
live startup lease and secure display snapshot in the surviving compositor.

The private request constructs only version 1 session-lock surfaces on an
already locked compositor without a live locker. It cannot change the lock
bit. Preserve opaque rendering during configuration and require rendered
frames for acknowledgement. The replacement validates its own flushed
configurations, the attested compositor connection and current login. It
starts a new generation without inheriting any approval or operation.

An abandoned display mutation keeps exclusive rendering and input. Only
after verified safety compensation may its renderer composite the new
session lock surfaces over opaque black. Bind each to its actual queued
output buffer and hardware completion. Recheck all enabled outputs, their
current mapped surfaces and the replacement supervisor identity together
before notifying the lock manager. These frames cannot attest a display
write, approve a decision, transfer ownership or release a fence.

## Consequences

An unprovable predecessor, live owner, replaced compositor, lost lease or
failed acquisition leaves the lock closed. Future unlock still requires a
fresh managed request for the new identity. No recovery request can decide
the predecessor's display confirmation. The original acquisition deadline,
Control verification, assistive checks and Level A native qualification
remain mandatory. Component tests alone cannot establish those results.
