//! One separately prepared original Root power close. Kernel/checkpoint, native
//! lifetime, S17 and startup admission stay retained. No completion is inferred.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RestorationPower {
    Held,
    Retired(ComponentDigest),
    Released(ComponentDigest, ComponentDigest),
}

fn fingerprint(bytes: Vec<u8>) -> ComponentDigest {
    ComponentDigest::from_bytes(sha2::Sha256::digest(bytes).into())
}

// LNRG transfers only against held power. Its read-only LNRV witness stays
// attached to the original restoration even after the distinct LNCH transfer.
// The old terminal socket can close then, but its moved anchor and the actual
// completion channel must remain live throughout every post-close comparison.
fn restoration_witness(
    admission: &Admission,
    scope: &linura_core::DisplayRecoveryScope,
    initial: bool,
    read: impl FnOnce() -> Result<super::super::display_checkpoint::RestorationPowerHistory, String>,
    verify: impl FnOnce(RestorationPower) -> zbus::fdo::Result<()>,
) -> zbus::fdo::Result<()> {
    let key = scope.resource_id().map_err(|_| unavailable())?;
    let key = key.as_str();
    let Some(root) = admission.root_power_retirements.get(key) else {
        return verify(RestorationPower::Held);
    };
    if initial || !root.closed {
        return Err(unavailable());
    }
    let terminal = admission.finalizations.get(key).ok_or_else(unavailable)?;
    let live = admission.completions.get(key).ok_or_else(unavailable)?;
    let power = admission
        .power_retirements
        .get(key)
        .ok_or_else(unavailable)?;
    let current = admission.current_commits.get(key);
    let retirement = admission.final_retirements.get(key);
    let completed = retirement.and_then(|v| v.completed);
    // The spend callback holds admission through durable readback. The
    // channel advances just after that lock is dropped, so it may lag a
    // matching spend, but must never outrun one.
    let connected = || {
        (!live.channel.current_spent() || current.is_some_and(|v| v.spent))
            && (!live.channel.retirement_spent() || retirement.is_some_and(|v| v.spent))
            && (retirement.is_none() || live.channel.current_spent())
            && (completed.is_none() || live.channel.retirement_spent())
            && terminal.channel.transferred()
            && live.channel.power_spent()
    };
    if terminal.scope != *scope || live.scope != *scope || !power.spent || !connected() {
        return Err(unavailable());
    }
    let history = read().map_err(|_| unavailable())?;
    let transfer = history.root.parent().parent();
    if history.root.frames().scope() != scope
        || root.digest != fingerprint(history.root.canonical_bytes())
        || power.digest != fingerprint(history.root.parent().canonical_bytes())
        || live.digest != fingerprint(transfer.canonical_bytes())
        || terminal.digest != fingerprint(transfer.parent().terminal().canonical_bytes())
        || history.current != current.map(|v| (v.digest, v.spent))
        || history.retirement != retirement.map(|v| (v.digest, v.spent))
        || (history.released.is_some() && !live.channel.retirement_spent())
    {
        return Err(unavailable());
    }
    if let Some(digest) = completed {
        let released = history.released.ok_or_else(unavailable)?;
        // The same verified snapshot links ReleasedCurrent to both spends.
        if fingerprint(released.canonical_bytes()) != digest {
            return Err(unavailable());
        }
        verify(RestorationPower::Released(root.digest, digest))?;
    } else {
        verify(RestorationPower::Retired(root.digest))?;
    }
    if !connected() {
        return Err(unavailable());
    }
    Ok(())
}

fn current(record: &NativeDisplayRootRetirementPreparation) -> zbus::fdo::Result<()> {
    let window = record.frames().window();
    let wall = unix_ms()?;
    let boot = boot_ms()?;
    if wall < window.observed_unix_ms
        || wall >= record.expires_at_unix_ms()
        || boot < window.observed_boot_ms
        || boot >= window.deadline_boot_ms
    {
        return Err(unavailable());
    }
    Ok(())
}
impl NativeProtection {
    pub(super) fn verify_restoration_witness(
        &self,
        admission: &Admission,
        scope: &linura_core::DisplayRecoveryScope,
        restoration: &NativeDisplayRestorationReservation,
        initial: bool,
    ) -> zbus::fdo::Result<()> {
        restoration_witness(
            admission,
            scope,
            initial,
            || super::super::display_checkpoint::read_restoration_power_history(restoration),
            |power| match power {
                RestorationPower::Held => self.original_for_scope(admission, scope).map(drop),
                RestorationPower::Retired(prepared) => self
                    .retired_original_for_scope(admission, scope, &prepared)
                    .map(drop),
                RestorationPower::Released(prepared, completed) => {
                    let payload = self
                        .witnesses
                        .read_released_original(
                            &dispatch(scope.original_dispatch())?,
                            &prepared,
                            &completed,
                            &self.channel,
                        )
                        .map_err(|_| unavailable())?;
                    self.require_scope_startups(admission, scope, &payload)
                }
            },
        )
    }
    pub(super) fn completion_root_power_scope_live(
        &self,
        admission: &Admission,
        record: &NativeDisplayCompletionPreparation,
        transferred: bool,
    ) -> zbus::fdo::Result<Vec<u8>> {
        let key = record
            .frames()
            .scope()
            .resource_id()
            .map_err(|_| unavailable())?;
        let Some(retired) = admission
            .root_power_retirements
            .get(key.as_str())
            .filter(|entry| entry.closed)
        else {
            return self.completion_scope_live(admission, record, transferred);
        };
        if !transferred {
            return Err(unavailable());
        }
        let prepared =
            super::super::display_checkpoint::read_prepared_root_power(record.frames().scope())
                .map_err(|_| unavailable())?;
        if prepared.parent().parent().canonical_bytes() != record.canonical_bytes()
            || ComponentDigest::from_bytes(sha2::Sha256::digest(prepared.canonical_bytes()).into())
                != retired.digest
        {
            return Err(unavailable());
        }
        let payload =
            self.retired_original_for_scope(admission, record.frames().scope(), &retired.digest)?;
        self.completion_scope_from_original(admission, record, true, payload)
    }
    pub(super) fn retire_root_power_mechanism(
        &self,
        sender: &str,
        record: NativeDisplayRootRetirementPreparation,
    ) -> zbus::fdo::Result<bool> {
        self.admit_control(sender)?;
        current(&record)?;
        let scope = record.frames().scope();
        let key = scope.resource_id().map_err(|_| unavailable())?;
        let mut admission = super::super::protection_lock::acquire(
            &self.admission,
            super::super::protection_lock::BUDGET,
        )
        .map_err(|_| unavailable())?;
        self.completion_scope_live(&admission, record.parent().parent(), true)?;
        let completion = admission
            .completions
            .get(key.as_str())
            .ok_or_else(unavailable)?;
        let native = admission
            .power_retirements
            .get(key.as_str())
            .ok_or_else(unavailable)?;
        if admission
            .retirement_owners
            .get(key.as_str())
            .map(String::as_str)
            != Some(sender)
            || completion.scope != *scope
            || !completion.channel.power_spent()
            || !native.spent
            || native.digest
                != ComponentDigest::from_bytes(
                    sha2::Sha256::digest(record.parent().canonical_bytes()).into(),
                )
            || admission.root_power_retirements.len() >= MAX_STARTUPS
            || admission.root_power_retirements.contains_key(key.as_str())
        {
            return Err(unavailable());
        }
        let restoration =
            super::super::display_checkpoint::read_restoration(scope).map_err(|_| unavailable())?;
        let spent = super::super::display_checkpoint::read_power_retirement(&restoration, true)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if spent.canonical_bytes() != record.parent().canonical_bytes() {
            return Err(unavailable());
        }
        let digest =
            ComponentDigest::from_bytes(sha2::Sha256::digest(record.canonical_bytes()).into());
        admission.root_power_retirements.insert(
            key.as_str().into(),
            RootPowerRetirementReservation {
                digest,
                closed: false,
            },
        );
        super::super::display_checkpoint::reserve_root_power_retirement(&record)
            .map_err(|_| unavailable())?;
        let retained = super::super::display_checkpoint::read_root_power_retirement(&restoration)
            .map_err(|_| unavailable())?
            .ok_or_else(unavailable)?;
        if retained.canonical_bytes() != record.canonical_bytes() {
            return Err(unavailable());
        }
        self.completion_scope_live(&admission, record.parent().parent(), true)?;
        self.admit_control(sender)?;
        self.witnesses
            .retire_power(
                &dispatch(scope.original_dispatch())?,
                digest,
                &self.channel,
                || {
                    current(&record)
                        .map_err(|_| "root power preparation expired before effect".into())
                },
            )
            .map_err(|_| unavailable())?;
        // No fallible operation intervenes between close and phase publication.
        admission
            .root_power_retirements
            .get_mut(key.as_str())
            .ok_or_else(unavailable)?
            .closed = true;
        self.admit_control(sender)?;
        Ok(true) // Close ACK only; independent logind processing remains required.
    }
    pub(super) fn read_root_power_mechanism(
        &self,
        sender: &str,
        scope: linura_core::DisplayRecoveryScope,
    ) -> zbus::fdo::Result<OriginalRootPowerRead> {
        self.admit_control(sender)?;
        let admission = super::super::protection_lock::acquire(
            &self.admission,
            super::super::protection_lock::BUDGET,
        )
        .map_err(|_| unavailable())?;
        let key = scope.resource_id().map_err(|_| unavailable())?;
        let memory = admission
            .root_power_retirements
            .get(key.as_str())
            .filter(|entry| entry.closed)
            .ok_or_else(unavailable)?;
        let record = super::super::display_checkpoint::read_prepared_root_power(&scope)
            .map_err(|_| unavailable())?;
        let payload =
            self.completion_lifetime_scope_live(&admission, record.parent().parent(), true)?;
        let completion = admission
            .completions
            .get(key.as_str())
            .ok_or_else(unavailable)?;
        if completion.scope != scope
            || !completion.channel.power_spent()
            || memory.digest
                != ComponentDigest::from_bytes(
                    sha2::Sha256::digest(record.canonical_bytes()).into(),
                )
        {
            return Err(unavailable());
        }
        if let Some(completed) = admission
            .final_retirements
            .get(key.as_str())
            .and_then(|v| v.completed)
        {
            self.witnesses
                .verify_released_power_absent(
                    &dispatch(scope.original_dispatch())?,
                    &memory.digest,
                    &completed,
                    &self.channel,
                )
                .map_err(|_| unavailable())?;
        } else {
            self.witnesses
                .verify_retired_power_absent(
                    &dispatch(scope.original_dispatch())?,
                    &memory.digest,
                    &self.channel,
                )
                .map_err(|_| unavailable())?;
        }
        self.admit_control(sender)?;
        let current_commit = self.current_commit_record(&admission, &scope)?;
        Ok((record.canonical_bytes(), payload, current_commit, true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::display_checkpoint::{RestorationPowerHistory, tests::original_power_history};
    use crate::display_completion_grant::{
        self as completion,
        tests::{frame, identity, pair, quiesced},
    };

    #[test]
    fn restoration_transfer_and_early_probes_require_the_actual_held_witness() {
        let (_, released) = original_power_history();
        let scope = released.parent().frames().scope();
        let key = scope.resource_id().unwrap_or_else(|_| unreachable!());
        let mut admission = Admission::default();
        for initial in [true, false] {
            for held in [true, false] {
                let result = restoration_witness(
                    &admission,
                    scope,
                    initial,
                    || unreachable!("no retired history for a held witness"),
                    |phase| {
                        assert_eq!(phase, RestorationPower::Held);
                        if held { Ok(()) } else { Err(unavailable()) }
                    },
                );
                assert_eq!(result.is_ok(), held);
            }
        }
        // Neither partial publication nor an on-disk record without the
        // original in-memory lifetime can serve a probe or start a transfer.
        for closed in [false, true] {
            admission.root_power_retirements.insert(
                key.as_str().into(),
                RootPowerRetirementReservation {
                    digest: fingerprint(released.parent().parent().parent().canonical_bytes()),
                    closed,
                },
            );
            for initial in [true, false] {
                assert!(
                    restoration_witness(
                        &admission,
                        scope,
                        initial,
                        || unreachable!("missing live anchor"),
                        |_| unreachable!("no held fallback")
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn restoration_uses_the_moved_anchor_through_power_close_and_final_release()
    -> Result<(), String> {
        let (_, released) = original_power_history();
        let retired = released.parent();
        let current = retired.parent();
        let root = current.parent();
        let power = root.parent();
        let transfer = power.parent();
        let scope = root.frames().scope();
        let key = scope.resource_id().map_err(|e| e.to_string())?;
        let key = key.as_str();
        let (terminal, old_native, old_worker) = quiesced();
        let state = completion::ChannelState::reserved();
        let lifetime = completion::Lifetime::new(state.clone());
        let moved = terminal.clone();
        let (mut socket, mut native) = pair();
        let worker = std::thread::spawn(move || {
            completion::serve(
                &mut socket,
                &[7; 32],
                lifetime,
                identity,
                |_| Ok(()),
                || moved.transfer(),
                |_| Ok(()),
                |_| Ok(()),
                |_| Ok(()),
                |_| Err(unavailable()),
            )
        });
        let exchange = |native: &mut UnixStream, request: [u8; 48]| {
            native
                .write_all(&request)
                .unwrap_or_else(|e| unreachable!("{e}"));
            let mut response = [0; 48];
            native
                .read_exact(&mut response)
                .unwrap_or_else(|e| unreachable!("{e}"));
            assert_eq!(response, request);
        };
        exchange(&mut native, frame(b"LNCH:1\n\0", 1, [7; 32]));
        drop(old_native);
        old_worker.join().unwrap_or_else(|_| unreachable!());
        assert!(terminal.transferred() && terminal.phase().is_err());
        let mut admission = Admission::default();
        let prepared = fingerprint(root.canonical_bytes());
        let completed = fingerprint(released.canonical_bytes());
        admission.finalizations.insert(
            key.into(),
            FinalizationReservation {
                scope: scope.clone(),
                digest: fingerprint(transfer.parent().terminal().canonical_bytes()),
                channel: terminal,
            },
        );
        admission.completions.insert(
            key.into(),
            CompletionReservation {
                scope: scope.clone(),
                digest: fingerprint(transfer.canonical_bytes()),
                channel: state,
            },
        );
        admission.power_retirements.insert(
            key.into(),
            PowerRetirementReservation {
                digest: fingerprint(power.canonical_bytes()),
                spent: true,
            },
        );
        admission.root_power_retirements.insert(
            key.into(),
            RootPowerRetirementReservation {
                digest: prepared,
                closed: true,
            },
        );
        let current_spend = Some((current.record_digest(), true));
        let final_spend = Some((fingerprint(retired.canonical_bytes()), true));
        let read = |current, retirement, complete| -> Result<_, String> {
            Ok(RestorationPowerHistory {
                root: NativeDisplayRootRetirementPreparation::decode(&root.canonical_bytes())?,
                current,
                retirement,
                released: if complete {
                    Some(NativeDisplayReleasedCurrentRecord::decode(
                        &released.canonical_bytes(),
                    )?)
                } else {
                    None
                },
            })
        };
        let check = |admission: &Admission, history, expected| {
            restoration_witness(
                admission,
                scope,
                false,
                || history,
                |phase| {
                    if phase == expected {
                        Ok(())
                    } else {
                        Err(unavailable())
                    }
                },
            )
        };
        let closed = RestorationPower::Retired(prepared);
        let final_phase = RestorationPower::Released(prepared, completed);
        let early = |admission: &Admission| check(admission, read(None, None, false), closed);
        let complete = |admission: &Admission| {
            check(
                admission,
                read(current_spend, final_spend, true),
                final_phase,
            )
        };
        assert!(early(&admission).is_err()); // No native power spend yet.
        exchange(&mut native, frame(b"LNPR:1\n\0", 2, [8; 32]));
        assert!(early(&admission).is_ok());
        assert!(
            restoration_witness(
                &admission,
                scope,
                true,
                || read(None, None, false),
                |_| Ok(())
            )
            .is_err()
        );
        assert!(
            restoration_witness(&admission, scope, false, || Err("lost".into()), |_| Ok(()))
                .is_err()
        );
        assert!(
            restoration_witness(
                &admission,
                scope,
                false,
                || read(None, None, false),
                |_| Err(unavailable())
            )
            .is_err()
        );
        let mut saved = admission
            .completions
            .remove(key)
            .ok_or("missing completion")?;
        assert!(early(&admission).is_err());
        let digest = saved.digest;
        saved.digest = completed;
        admission.completions.insert(key.into(), saved);
        assert!(early(&admission).is_err());
        admission
            .completions
            .get_mut(key)
            .ok_or("missing completion")?
            .digest = digest;
        assert!(early(&admission).is_ok());

        admission.current_commits.insert(
            key.into(),
            CurrentCommitReservation {
                digest: current.record_digest(),
                spent: true,
            },
        );
        // The spend flag precedes storage. Only matching storage can
        // preserve the witness in the interval before the channel advances.
        let committed =
            |admission: &Admission, marker| check(admission, read(marker, None, false), closed);
        let unspent = Some((current.record_digest(), false));
        assert!(committed(&admission, unspent).is_err());
        assert!(committed(&admission, current_spend).is_ok());
        exchange(&mut native, frame(b"LNCF:1\n\0", 3, [9; 32]));
        assert!(committed(&admission, current_spend).is_ok());
        for marker in [None, unspent, Some((prepared, true))] {
            assert!(committed(&admission, marker).is_err());
        }
        let saved = admission
            .current_commits
            .remove(key)
            .ok_or("missing current")?;
        assert!(early(&admission).is_err()); // Channel outran memory and storage.
        admission.current_commits.insert(key.into(), saved);
        admission.final_retirements.insert(
            key.into(),
            FinalRetirementReservation {
                digest: fingerprint(retired.canonical_bytes()),
                spent: true,
                completed: None,
            },
        );
        let retired_probe = |admission: &Admission, marker| {
            check(admission, read(current_spend, marker, false), closed)
        };
        let unspent = Some((fingerprint(retired.canonical_bytes()), false));
        assert!(retired_probe(&admission, unspent).is_err());
        assert!(retired_probe(&admission, final_spend).is_ok());
        let published = |admission: &Admission| {
            check(admission, read(current_spend, final_spend, true), closed)
        };
        assert!(published(&admission).is_err()); // Metadata before native retirement.
        admission
            .final_retirements
            .get_mut(key)
            .ok_or("missing retirement")?
            .completed = Some(completed);
        assert!(complete(&admission).is_err()); // Memory cannot replace the channel either.
        admission
            .final_retirements
            .get_mut(key)
            .ok_or("missing retirement")?
            .completed = None;
        exchange(&mut native, frame(b"LNCA:1\n\0", 4, [10; 32]));
        assert!(retired_probe(&admission, final_spend).is_ok());
        // Metadata publication may precede the live power transition.
        assert!(published(&admission).is_ok());
        assert!(complete(&admission).is_err());
        for marker in [None, unspent, Some((prepared, true))] {
            assert!(retired_probe(&admission, marker).is_err());
        }
        let mut saved = admission
            .final_retirements
            .remove(key)
            .ok_or("missing retirement")?;
        assert!(committed(&admission, current_spend).is_err());
        saved.completed = Some(completed);
        admission.final_retirements.insert(key.into(), saved);
        assert!(complete(&admission).is_ok());
        assert!(retired_probe(&admission, final_spend).is_err()); // Missing released record.
        admission
            .final_retirements
            .get_mut(key)
            .ok_or("missing retirement")?
            .completed = Some(prepared);
        assert!(complete(&admission).is_err());
        admission
            .final_retirements
            .get_mut(key)
            .ok_or("missing retirement")?
            .completed = Some(completed);

        // A replay during the witness check consumes the live channel. Even
        // matching historical bytes cannot rescue this probe or a later one.
        assert!(
            restoration_witness(
                &admission,
                scope,
                false,
                || read(current_spend, final_spend, true),
                |_| {
                    native
                        .write_all(&frame(b"LNCA:1\n\0", 5, [10; 32]))
                        .unwrap_or_else(|e| unreachable!("{e}"));
                    assert!(worker.join().unwrap_or_else(|_| unreachable!()).is_err());
                    Ok(())
                }
            )
            .is_err()
        );
        assert!(complete(&admission).is_err());
        Ok(())
    }
}
