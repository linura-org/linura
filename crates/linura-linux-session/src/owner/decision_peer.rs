//! A synchronous Control decision may use several native adapter clones.
//! Bind them to one live D-Bus peer without retaining any observations.
use super::*;
use std::cell::RefCell;

struct DisplayDecisionPeer {
    control: String,
    uid: u32,
    owner: Option<NativeOwnerIdentity>,
}

thread_local! {
    static DECISION_PEER: RefCell<Option<DisplayDecisionPeer>> = const { RefCell::new(None) };
}

struct DecisionPeerScope;

impl DecisionPeerScope {
    fn enter(control: String, uid: u32) -> Result<Self, String> {
        DECISION_PEER.with(|slot| {
            let mut slot = slot.borrow_mut();
            if slot.is_some() {
                return Err("a native display decision is already bound on this thread".into());
            }
            *slot = Some(DisplayDecisionPeer {
                control,
                uid,
                owner: None,
            });
            Ok(Self)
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
    let bound = DECISION_PEER.with(|slot| {
        slot.borrow()
            .as_ref()
            .filter(|peer| peer.control == control && peer.uid == uid)
            .map(|peer| peer.owner.clone())
    });
    match bound {
        None => discover(),
        Some(Some(owner)) => {
            // A failed check ends the use of this binding. No rediscovery may
            // switch the decision to a different process or bus connection.
            revalidate(&owner)?;
            Ok(owner)
        }
        Some(None) => {
            let owner = discover()?;
            DECISION_PEER.with(|slot| {
                slot.borrow_mut()
                    .as_mut()
                    .filter(|peer| {
                        peer.control == control && peer.uid == uid && peer.owner.is_none()
                    })
                    .ok_or("native display decision scope changed during discovery")?
                    .owner = Some(owner.clone());
                Ok::<(), String>(())
            })?;
            Ok(owner)
        }
    }
}

impl NativeSessionChannel {
    /// Keep the native probes of one synchronous protected display decision
    /// on the same attested peer. Original discovery, live per-call
    /// attestation and provider evidence checks continue to apply.
    pub fn with_display_decision_peer<T>(
        &self,
        principal: &PrincipalId,
        decide: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        self.require_role(NativeSessionRole::Control)?;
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
        let _scope = DecisionPeerScope::enter(control.as_str().into(), uid)?;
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
        if self.role != NativeSessionRole::Control {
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
        {
            let _scope = DecisionPeerScope::enter(":1.9".into(), 1000)?;
            assert!(DecisionPeerScope::enter(":1.9".into(), 1000).is_err());
            // An incomplete initial snapshot still refuses discovery.
            assert!(unbound().is_err());
            assert_eq!(
                select_peer(":1.9", 1000, || Ok(owner.clone()), |_| unreachable!())?,
                owner
            );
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
        assert!(unbound().is_err());
        Ok(())
    }
}
