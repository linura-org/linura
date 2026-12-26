//! A synchronous Control decision may use several native adapter clones.
//! Bind them to one live D-Bus peer without retaining any observations.
use super::*;
use std::cell::RefCell;
use std::sync::{Arc, Weak};

#[derive(Clone)]
struct DisplayDecisionPeer {
    control: String,
    uid: u32,
    owner: NativeOwnerIdentity,
    scope: Weak<()>,
}

thread_local! {
    static DECISION_PEER: RefCell<Option<DisplayDecisionPeer>> = const { RefCell::new(None) };
}

struct DecisionPeerScope {
    _lifetime: Arc<()>,
}

impl DecisionPeerScope {
    fn enter(
        control: String,
        uid: u32,
        discover: impl FnOnce() -> Result<NativeOwnerIdentity, String>,
    ) -> Result<Self, String> {
        if DECISION_PEER.with(|slot| slot.borrow().is_some()) {
            return Err("a native display decision is already bound on this thread".into());
        }
        let owner = discover()?;
        if owner.uid != uid {
            return Err("native display owner differs from the decision principal".into());
        }
        DECISION_PEER.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_some() {
                return Err("a native display decision is already bound on this thread".into());
            }
            let lifetime = Arc::new(());
            *slot = Some(DisplayDecisionPeer {
                control,
                uid,
                owner,
                scope: Arc::downgrade(&lifetime),
            });
            Ok(Self {
                _lifetime: lifetime,
            })
        })
    }
}

impl Drop for DecisionPeerScope {
    fn drop(&mut self) {
        DECISION_PEER.with(|slot| {
            slot.borrow_mut().take();
        });
    }
}

fn select_peer(
    control: &str,
    uid: u32,
    discover: impl FnOnce() -> Result<NativeOwnerIdentity, String>,
    revalidate: impl FnOnce(&NativeOwnerIdentity) -> Result<(), String>,
) -> Result<NativeOwnerIdentity, String> {
    let bound = DECISION_PEER.with(|slot| slot.borrow().clone());
    match bound {
        None => discover(),
        Some(peer)
            if peer.control != control || peer.uid != uid || peer.scope.upgrade().is_none() =>
        {
            Err("native display decision scope differs or expired".into())
        }
        Some(DisplayDecisionPeer { owner, scope, .. }) => {
            // A failed check ends the use of this binding. No rediscovery may
            // switch the decision to a different process or bus connection.
            revalidate(&owner)?;
            if scope.upgrade().is_none() {
                return Err("native display decision ended during revalidation".into());
            }
            Ok(owner)
        }
    }
}

impl NativeSessionChannel {
    /// Constrain a single fresh display/coverage probe thread to an owner
    /// already discovered by this decision. No connection or evidence leaves
    /// the caller. Workers cannot select a peer for the calling thread.
    pub fn display_probe_binding(
        provider: &linura_core::ProviderId,
    ) -> Option<Box<dyn FnOnce() -> bool + Send>> {
        if !matches!(
            provider.as_str(),
            linura_observation::DISPLAY_PROVIDER | "session-locker"
        ) {
            return None;
        }
        let binding = DECISION_PEER.with(|slot| slot.borrow().clone())?;
        Some(Box::new(move || {
            DECISION_PEER.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot.is_some() || binding.scope.upgrade().is_none() {
                    return false;
                }
                *slot = Some(binding);
                true
            })
        }))
    }

    /// Keep the native probes of one synchronous protected display decision
    /// on the same attested peer. Original discovery, live per-call
    /// attestation and provider evidence checks continue to apply.
    pub fn with_display_decision_peer<T>(
        &self,
        principal: &PrincipalId,
        decide: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let started = Instant::now();
        self.require_role_started(NativeSessionRole::Control, started)?;
        let uid = principal
            .as_str()
            .strip_prefix("unix:uid:")
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|uid| *uid != 0 && principal.as_str() == format!("unix:uid:{uid}"))
            .ok_or("native display decision requires a canonical nonroot principal")?;
        let control = self
            .connection
            .unique_name()
            .ok_or("native Control peer is absent")?;
        // Establish the supervised endpoint before the first parallel probes.
        // This only constrains identity. Each probe must revalidate the peer,
        // acquire its own fresh facts and verify the sender again afterward.
        let _scope = DecisionPeerScope::enter(control.as_str().into(), uid, || {
            let owner = self.discover_unbound(uid, started)?;
            owner_reply_budget(started.elapsed())?;
            Ok(owner)
        })?;
        decide()
    }

    pub(super) fn discover_for_display_decision(
        &self,
        uid: u32,
        started: Instant,
        discover: impl FnOnce() -> Result<NativeOwnerIdentity, String>,
    ) -> Result<NativeOwnerIdentity, String> {
        let Some(control) = self.connection.unique_name() else {
            return discover();
        };
        if self.role != Some(NativeSessionRole::Control) {
            return discover();
        }
        select_peer(control.as_str(), uid, discover, |owner| {
            self.revalidate(owner, started)?;
            owner_reply_budget(started.elapsed()).map(drop)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_probes_keep_the_original_peer_during_churn_and_refuse_replacement()
    -> Result<(), String> {
        let owner = NativeOwnerIdentity {
            unique_name: ":1.12".into(),
            uid: 1000,
            pid: 51,
            invocation: SecurityOwnerInvocationId::new("11111111-1111-4111-8111-111111111111")
                .map_err(|error| error.to_string())?,
        };
        let unavailable = || Err("unrelated connection vanished from the bus snapshot".into());
        let unbound = || select_peer(":1.9", 1000, unavailable, |_| unreachable!());
        assert!(unbound().is_err());
        let delayed;
        {
            // An incomplete initial snapshot still refuses discovery.
            assert!(DecisionPeerScope::enter(":1.9".into(), 1000, unavailable).is_err());
            assert!(DecisionPeerScope::enter(":1.9".into(), 1001, || Ok(owner.clone())).is_err());
            assert!(unbound().is_err());
            let _scope = DecisionPeerScope::enter(":1.9".into(), 1000, || Ok(owner.clone()))?;
            assert!(DecisionPeerScope::enter(":1.9".into(), 1000, || unreachable!()).is_err());
            // The very first observations can be dispatched to workers
            // before a synchronous frame or transfer call on this thread.
            for name in [linura_observation::DISPLAY_PROVIDER, "session-locker"] {
                let provider = linura_core::ProviderId::new(name).map_err(|e| e.to_string())?;
                let bind = NativeSessionChannel::display_probe_binding(&provider)
                    .ok_or("initial observation could rediscover another native owner")?;
                let selected = std::thread::spawn(move || {
                    assert!(bind());
                    let mut authenticated = false;
                    let result = select_peer(
                        ":1.9",
                        1000,
                        || unreachable!(),
                        |_| {
                            authenticated = true;
                            Ok(())
                        },
                    );
                    assert!(authenticated);
                    result
                })
                .join()
                .map_err(|_| "worker failed")??;
                assert_eq!(selected, owner);
            }
            for _ in 0..3 {
                let selected = select_peer(":1.9", 1000, unavailable, |retained| {
                    assert_eq!(*retained, owner);
                    Ok(())
                })?;
                assert_eq!(selected, owner);
            }
            assert!(select_peer(":1.8", 1000, unavailable, |_| unreachable!()).is_err());
            assert!(select_peer(":1.9", 1001, unavailable, |_| unreachable!()).is_err());
            let other_thread_unbound =
                std::thread::scope(|scope| scope.spawn(|| unbound().is_err()).join());
            assert!(matches!(other_thread_unbound, Ok(true)));
            let provider = linura_core::ProviderId::new(linura_observation::DISPLAY_PROVIDER)
                .map_err(|error| error.to_string())?;
            let binding = NativeSessionChannel::display_probe_binding(&provider)
                .ok_or("decision binding lost on display probe worker")?;
            let selected = std::thread::spawn(move || {
                assert!(binding());
                select_peer(":1.9", 1000, unavailable, |_| Ok(()))
            })
            .join()
            .map_err(|_| "worker failed")??;
            assert_eq!(selected, owner);
            let coverage = linura_core::ProviderId::new("session-locker")
                .map_err(|error| error.to_string())?;
            let other =
                linura_core::ProviderId::new("logind").map_err(|error| error.to_string())?;
            assert!(NativeSessionChannel::display_probe_binding(&other).is_none());
            let binding = NativeSessionChannel::display_probe_binding(&coverage)
                .ok_or("coverage probe binding absent")?;
            let lost = std::thread::spawn(move || {
                assert!(binding());
                select_peer(":1.9", 1000, || unreachable!(), |_| Err("lost".into()))
            })
            .join()
            .map_err(|_| "worker failed")?;
            assert_eq!(lost, Err("lost".into()));
            let nested = NativeSessionChannel::display_probe_binding(&coverage)
                .ok_or("coverage probe binding absent")?;
            assert!(!nested());
            delayed = NativeSessionChannel::display_probe_binding(&coverage)
                .ok_or("coverage probe binding absent")?;
            let mut replacement = owner.clone();
            replacement.unique_name = ":1.13".into();
            let fault = select_peer(
                ":1.9",
                1000,
                || Ok(replacement),
                |retained| {
                    assert_eq!(*retained, owner);
                    Err("original owner is gone".into())
                },
            );
            assert_eq!(fault, Err("original owner is gone".into()));
        }
        assert!(!delayed());
        assert!(unbound().is_err());
        Ok(())
    }
}
