# S21-6 — Workstation device-control convergence

**Status:** Draft implementation on the accepted display and power base. Integrated acceptance remains blocked.
**Milestone:** v0.10.0, S21-6 (within S21).
**Profile:** `arch-hyprland-v1` (development).

## Ownership and dependencies

This scope integrates the accepted S21 domain implementations across Linura Control Center, Quick Settings, ShellBridge, keyboard/OSD, CLI and SDK. It depends on the domain boundaries and accepted contracts for S17 session security/power (PR #241), S21 architecture (PR #257), and the reviewed S21-2 through S21-5 implementations (PRs #259–#262). Work on inert UI state, interface contracts and negative tests may proceed while those PRs are draft; mutation-capable integration cannot be accepted ahead of its domain dependency.

The normative requirements remain in:
- [S21 device authority ADR](../adr/0045-s21-workstation-device-authority.md).
- [S21 native qualification](../qualification/v0.10.0-s21.md).
- [v0.10 workstation milestone](../milestones/v0.10.0.md).
- [32-slice completion ledger](../../contracts/v010-workstation-slices.toml).

## Implemented on the accepted base

Control Center and Quick Settings host the same session and display components. A single ShellBridge controller owns request tracking, read-only diagnostics and the current presentation. The standalone Control Center scaffold remains dormant. No additional policy, executor or provider path is registered.

- In an active panel, Ctrl+D focuses display discovery, Ctrl+P focuses power and Ctrl+R focuses recovery when a request is retained. The shortcuts never submit an action. Use Tab and Enter or Space to activate controls.
- Open **Displays and devices** to ask Authority1 for a complete own-login observation. A missing, malformed, expired or substituted reply produces no inventory. The original observation expires within two seconds. Previously accepted details are labelled historical after expiry. Browsing advertised modes changes only the local preview. Feedback stays inside the focused panel and takes no input.
- Enter the complete retained display request ID to inspect owner-bound history. A pending report retains its original deadline. Indeterminate, undispatched, confirmed and restored reports describe that request alone. Never infer the present layout from transaction history.
- Review a power action, cancel locally or continue to the existing native lock flow. Focus starts on Cancel. Closing a panel, changing screens, losing focus or replacing the authority discards local previews. A dispatched request remains tracked through interruption. Use **Check recovery** to observe the retained request without replay.
- The compositor hint remains scoped to Quick Settings. Both panels expose the same logind advisory and per-user preference. SDK and CLI readers preserve the typed login, seat, observation and revision boundaries. A compare-and-set edit performs at most one write and checks the result with a separate read.

## Remaining integration

The merged display implementation exposes discovery and retained status in production. Its native Apply, Keep and Revert composition is gated by the disposable guest feature. This client cannot enable it. General activation requires accepted production authority and recovery. Hardware brightness (#260) and removable storage (#261) remain unavailable until each reviewed implementation lands. The shell infers no hardware absence from a missing backend.

## Requirements for final acceptance

- Reuse existing Control-owned typed operation identities, trusted risk floors, authenticated subjects, exact resource/generation and current authoritative observations for display, hardware backlight, power and removable media.
- Integrate Control Center, Quick Settings, optional keyboard/OSD, CLI and SDK without client-side authority or parallel mutation routes.
- Ensure all interfaces distinguish unsupported, unavailable, stale, denied, preparing, dispatched, indeterminate, recovering, independently verified and committed states as applicable. Never report a successful effect based only on a client animation or provider reply.
- Preserve original display Apply/Keep/Revert transaction identity, native protected-input/first-frame coverage and recovery; preserve S17 power/lock fencing, physical backlight safety and UDisks2/Polkit drive-sibling protections.
- Provide deterministic manual/no-model operation, restart/reconnect/timeout handling, safe notification content, keyboard/pointer parity, accessibility and multi-output/HiDPI behavior.
- Include positive, denial, stale-identity, lost-reply, process-loss, interruption and no-replay regressions for each supported path.

## Acceptance and explicit non-claims

Component cases cover cancellation, keyboard focus, read-only mode selection, malformed reports, stale generation and lost acknowledgements. They provide no native interaction or physical acceptance. Preserve the existing S17 request record and advisory store on rollback. The new presentation owns no persistent state or credentials.

Before the PR leaves draft: implement and internally review the actual integration, reconcile final accepted domain contracts, consolidate history, run every applicable exact-head CI/qualification gate, resolve findings, obtain final Codex review and record truthful acceptance evidence. S21-7 owns final cross-domain native acceptance; physical Q11 and release promotion remain separate gates.
