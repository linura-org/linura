# ADR 0054: Bind disposable guest SSH to a private QEMU serial channel

- **Status:** Proposed
- **Date:** 2026-12-29

## Context

The substrate builder and interactive workstation launcher reuse loopback
ports. A local listener can answer before a guest boots. A client key alone
cannot authenticate the recipient of source, package or evidence traffic.

## Decision

Trust the checked image, cloud-init seed, QEMU process and private run
storage. Generate a fresh Ed25519 host key inside each guest. Send only
the public fields over ttyS1 to an exclusive file beside the seed. Keep
the console on ttyS0. Reject malformed or reused publications. Parse the
key with OpenSSH before connecting. Require its exact match through a
private configuration shared by readiness, package helpers, reverse
forwarding, SSH and SCP. Disable ambient agent, DNS and global host trust.

## Consequences

These two paths require a working second UART and an OpenSSH client.
Abort on mismatch or readiness failure. Preserve diagnostics and start a
fresh run after investigating. Do not import a network-observed key.
The builder still sanitizes guest credentials before image publication.
The image must be rebuilt and verified against the changed builder.
This binding cannot defend against a compromised hypervisor, source,
guest image or process with the same host account. It grants no authority
over production systems and provides no independent recovery channel.
