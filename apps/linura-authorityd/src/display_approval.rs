//! Composition of sealed canonical Apply/terminal challenges with native review/PAM.
//! Public display execution remains unavailable until its complete recovery and
//! native acceptance are qualified. Neither this proof nor Polkit is an executor
//! credential; managed prepare and fresh pre-dispatch revalidation remain inward.
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

use crate::{INTERACTION_BUDGET, challenge_digest as digest, display_request};
use linura_control::{ManagedApprovalChallenge, ManagedApprovalClass, TrustedHumanApproval};
use linura_core::PrincipalId;
use linura_linux_session::{
    NativeDisplayApprovalBinding, NativeDisplayApprovalRequest, NativeSessionChannel,
};

const POLL: Duration = Duration::from_millis(100);

pub fn authorize(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    challenge: &ManagedApprovalChallenge,
) -> Result<Option<TrustedHumanApproval>, String> {
    if challenge.change_key() == linura_control::backlight_contract::NATIVE_CHANGE_KEY {
        return Err("backlight review requires the pinned panel and original caller".into());
    }
    let Some(request) = display_request(principal, challenge)? else {
        return Ok(None);
    };
    complete_native(channel, &request)?;
    Ok(Some(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        challenge,
    )))
}

// A protected review is not a layout change or an implicit lock operation.
// Both owner probes must match Control's original, settled unlocked login.
pub(crate) fn authorize_backlight(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    challenge: &ManagedApprovalChallenge,
) -> Result<TrustedHumanApproval, String> {
    if challenge.change_key() != linura_control::backlight_contract::NATIVE_CHANGE_KEY
        || challenge.principal() != principal
        || challenge.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err("backlight approval requires the original administrator challenge".into());
    }
    let scope = challenge
        .backlight_scope()
        .ok_or("missing backlight display binding")?;
    let (original, minimum, maximum) = challenge
        .backlight_levels()
        .ok_or("missing backlight calibration")?;
    let target = linura_core::BacklightResourceId::from_resource(challenge.resource())
        .map_err(|error| error.to_string())?;
    let change = linura_control::backlight_contract::ProposedBacklightChange::new(
        target,
        challenge.desired_value(),
        minimum,
        maximum,
    )
    .map_err(|_| "invalid backlight approval value")?;
    let request = NativeDisplayApprovalRequest::new_backlight(
        principal.clone(),
        challenge.request_id().clone(),
        challenge.plan_id().clone(),
        digest(challenge.request_digest())?,
        digest(challenge.observation_digest())?,
        digest(challenge.review_digest())?,
        scope,
        change.target(),
        original,
        change.native_value(),
        minimum,
        maximum,
        challenge.reason(),
        INTERACTION_BUDGET,
    )?;
    let revalidate = || {
        let deadline = Instant::now() + request.remaining()?.min(Duration::from_secs(2));
        if channel.observe_backlight_owner_before(&scope.lock, deadline)? != *scope {
            return Err("protected backlight owner or display scope changed".to_owned());
        }
        request.remaining()?;
        Ok(())
    };
    revalidate()?;
    complete_native(channel, &request)?;
    revalidate()?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        challenge,
    ))
}

pub fn authorize_finalization(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    challenge: &linura_control::OriginalDisplayFinalizationChallenge,
) -> Result<TrustedHumanApproval, String> {
    let managed = challenge.managed();
    if managed.principal() != principal
        || managed.change_key() != "finalize_original"
        || managed.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err("terminal native approval has another principal/class/purpose".into());
    }
    let effect = linura_provider_sdk::display_finalization_effect(challenge.material())?;
    if effect.resource != *managed.resource()
        || effect.canonical_payload.as_slice() != managed.desired_value().as_bytes()
    {
        return Err(
            "terminal native approval material differs from the canonical challenge".into(),
        );
    }
    let request = NativeDisplayApprovalRequest::new_finalization(
        principal.clone(),
        managed.request_id().clone(),
        managed.plan_id().clone(),
        digest(managed.request_digest())?,
        digest(managed.observation_digest())?,
        digest(managed.review_digest())?,
        challenge.material(),
        managed.reason(),
        INTERACTION_BUDGET,
    )?;
    complete_native(channel, &request)?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        managed,
    ))
}

pub fn authorize_ordinary_release(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    challenge: &linura_control::OrdinaryDisplayReleaseChallenge,
) -> Result<TrustedHumanApproval, String> {
    let managed = challenge.managed();
    if managed.principal() != principal
        || managed.change_key() != "release_ordinary"
        || managed.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err("ordinary release native approval has another principal/class/purpose".into());
    }
    let effect = linura_provider_sdk::display_ordinary_release_effect(challenge.material())?;
    if effect.resource != *managed.resource()
        || effect.canonical_payload.as_slice() != managed.desired_value().as_bytes()
    {
        return Err("ordinary release material differs from its canonical challenge".into());
    }
    let request = NativeDisplayApprovalRequest::new_ordinary_release(
        principal.clone(),
        managed.request_id().clone(),
        managed.plan_id().clone(),
        digest(managed.request_digest())?,
        digest(managed.observation_digest())?,
        digest(managed.review_digest())?,
        challenge.material(),
        managed.reason(),
        INTERACTION_BUDGET,
    )?;
    complete_native(channel, &request)?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        managed,
    ))
}

pub fn authorize_kept_adoption(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    review: &linura_control::KeptDisplayAdoptionReview,
) -> Result<TrustedHumanApproval, String> {
    let challenge = review.challenge();
    if challenge.principal() != principal
        || challenge.change_key() != "adopt_kept"
        || challenge.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err("kept adoption approval has another principal/class/purpose".into());
    }
    let effect = linura_provider_sdk::display_kept_adoption_effect(review.material())?;
    if effect.resource != *challenge.resource()
        || effect.canonical_payload.as_slice() != challenge.desired_value().as_bytes()
    {
        return Err("kept adoption material differs from the canonical challenge".into());
    }
    let request = NativeDisplayApprovalRequest::new_kept_adoption(
        principal.clone(),
        challenge.request_id().clone(),
        challenge.plan_id().clone(),
        digest(challenge.request_digest())?,
        digest(challenge.observation_digest())?,
        digest(challenge.review_digest())?,
        review.material(),
        challenge.reason(),
        INTERACTION_BUDGET,
    )?;
    complete_native(channel, &request)?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        challenge,
    ))
}

pub fn authorize_kept_predecessor_retirement(
    channel: &NativeSessionChannel,
    principal: &PrincipalId,
    review: &linura_control::KeptPredecessorRetirementApproval<'_>,
) -> Result<TrustedHumanApproval, String> {
    let challenge = review.challenge();
    if challenge.principal() != principal
        || challenge.change_key() != "retire_kept_predecessor"
        || challenge.approval_class() != ManagedApprovalClass::Administrator
    {
        return Err(
            "kept predecessor retirement approval has another principal/class/purpose".into(),
        );
    }
    use linura_provider_sdk::{ComponentDigest, KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX};
    let payload = challenge.desired_value();
    linura_provider_sdk::display_kept_predecessor_retirement_effect(challenge.resource(), payload)?;
    let target = linura_provider_sdk::kept_predecessor_retirement_scope(challenge.resource())?;
    let material = linura_core::DisplayKeptAdoptionMaterial::decode(review.replacement_material())
        .map_err(|error| error.to_string())?;
    if target.current() != material.current().topology()
        || target.original_dispatch() != material.release().lineage().original_dispatch
        || review.root_inventory().predecessor_dispatch.to_hex() != target.original_dispatch()
    {
        return Err(
            "kept predecessor retirement approval does not match the live replacement".into(),
        );
    }
    let comparison = ComponentDigest::parse_hex(
        payload
            .strip_prefix(KEPT_PREDECESSOR_RETIREMENT_PAYLOAD_PREFIX)
            .ok_or("retirement review domain differs")?,
    )
    .map_err(|error| error.to_string())?;
    let request = NativeDisplayApprovalRequest::new_kept_predecessor_retirement(
        principal.clone(),
        challenge.request_id().clone(),
        challenge.plan_id().clone(),
        digest(challenge.request_digest())?,
        digest(challenge.observation_digest())?,
        digest(challenge.review_digest())?,
        review.replacement_material(),
        ComponentDigest::parse_hex(&review.replacement().dispatch_digest)
            .map_err(|error| error.to_string())?,
        comparison,
        challenge.reason(),
        INTERACTION_BUDGET,
    )?;
    complete_native(channel, &request)?;
    Ok(TrustedHumanApproval::from_authorized_challenge(
        principal.clone(),
        challenge,
    ))
}

pub(crate) fn complete_native(
    channel: &NativeSessionChannel,
    request: &NativeDisplayApprovalRequest,
) -> Result<(), String> {
    let port = channel
        .bind_display_approval(request)
        .map_err(|detail| format!("display protected approval binding: {detail}"))?;
    complete(&port, &|| request.remaining(), &thread::sleep)
}

trait Port {
    fn arm(&self) -> Result<bool, String>;
    fn ready(&self) -> Result<bool, String>;
    fn authenticate(&self) -> Result<(), String>;
    fn consume(&self) -> Result<bool, String>;
    fn cancel(&self);
}

struct Pending<'a, P: Port> {
    port: &'a P,
    consumed: bool,
}
impl<P: Port> Drop for Pending<'_, P> {
    fn drop(&mut self) {
        if !self.consumed {
            self.port.cancel();
        }
    }
}

fn complete<P: Port>(
    port: &P,
    remaining: &impl Fn() -> Result<Duration, String>,
    wait: &impl Fn(Duration),
) -> Result<(), String> {
    // Register cleanup before Arm: a lost reply can leave the native view live.
    // Its exact immutable scope cannot cancel a later or replaced conversation.
    let mut pending = Pending {
        port,
        consumed: false,
    };
    remaining()?;
    if !port
        .arm()
        .map_err(|detail| format!("display protected approval arm: {detail}"))?
    {
        return Err("native display owner refused the scoped review".into());
    }
    remaining()?;
    loop {
        remaining()?;
        let ready = port
            .ready()
            .map_err(|detail| format!("display protected approval ready: {detail}"))?;
        remaining()?;
        if ready {
            break;
        }
        wait(POLL.min(remaining()?));
    }
    // Only the native owner may report that the final physically acknowledged
    // page and fresh frame are ready. Control owns bounded scheduling; the
    // native adapter never polls, renews a deadline or supplies approval itself.
    let _ = writeln!(io::stderr(), "linura-s21-display: control-polkit-request");
    port.authenticate().map_err(|detail| {
        let _ = writeln!(io::stderr(), "linura-s21-display: control-polkit-refused");
        format!("display protected approval authenticate: {detail}")
    })?;
    let _ = writeln!(io::stderr(), "linura-s21-display: control-polkit-approved");
    remaining()?;
    if !port
        .consume()
        .map_err(|detail| format!("display protected approval consume: {detail}"))?
    {
        return Err("native display owner did not prove fresh scoped authentication".into());
    }
    remaining()?; // A late consume reply cannot authorize dispatch.
    pending.consumed = true;
    let _ = writeln!(io::stderr(), "linura-s21-display: control-display-consumed");
    Ok(())
}

impl Port for NativeDisplayApprovalBinding<'_> {
    fn arm(&self) -> Result<bool, String> {
        self.arm()
    }
    fn ready(&self) -> Result<bool, String> {
        self.ready()
    }
    fn authenticate(&self) -> Result<(), String> {
        self.authenticate()
    }
    fn consume(&self) -> Result<bool, String> {
        self.consume()
    }
    fn cancel(&self) {
        let _cancelled_or_unavailable = self.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn value<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
        result.unwrap_or_else(|e| unreachable!("{e:?}"))
    }
    struct Fake {
        calls: RefCell<Vec<&'static str>>,
        budget: Cell<u64>,
        waiting: Cell<bool>,
        fault: Option<&'static str>,
        late: Option<&'static str>,
        refused: Option<&'static str>,
    }
    impl Fake {
        fn new() -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                budget: Cell::new(1000),
                waiting: Cell::new(true),
                fault: None,
                late: None,
                refused: None,
            }
        }
        fn call(&self, stage: &'static str) -> Result<bool, String> {
            self.calls.borrow_mut().push(stage);
            if self.late == Some(stage) {
                self.budget.set(0);
            }
            if self.fault == Some(stage) {
                return Err("native unavailable".into());
            }
            Ok(self.refused != Some(stage))
        }
        fn run(&self) -> Result<(), String> {
            complete(
                self,
                &|| {
                    if self.budget.get() == 0 {
                        Err("original deadline expired".into())
                    } else {
                        Ok(Duration::from_millis(self.budget.get()))
                    }
                },
                &|delay| {
                    self.calls.borrow_mut().push("wait");
                    self.waiting.set(false);
                    self.budget
                        .set(self.budget.get().saturating_sub(delay.as_millis() as u64));
                },
            )
        }
    }
    impl Port for Fake {
        fn arm(&self) -> Result<bool, String> {
            self.call("arm")
        }
        fn ready(&self) -> Result<bool, String> {
            Ok(self.call("ready")? && !self.waiting.get())
        }
        fn authenticate(&self) -> Result<(), String> {
            if self.call("authenticate")? {
                Ok(())
            } else {
                Err("denied".into())
            }
        }
        fn consume(&self) -> Result<bool, String> {
            self.call("consume")
        }
        fn cancel(&self) {
            self.calls.borrow_mut().push("cancel");
        }
    }
    #[test]
    fn fresh_ready_frame_precedes_authentication_and_one_native_consumption() {
        let port = Fake::new();
        assert!(port.run().is_ok());
        assert_eq!(
            *port.calls.borrow(),
            ["arm", "ready", "wait", "ready", "authenticate", "consume"]
        );
    }
    #[test]
    fn every_uncertain_or_late_reply_cancels_without_advancing_or_retrying() {
        for stage in ["arm", "ready", "authenticate", "consume"] {
            for late in [false, true] {
                let mut port = Fake::new();
                if late {
                    port.late = Some(stage);
                } else {
                    port.fault = Some(stage);
                }
                assert!(port.run().is_err());
                let calls = port.calls.borrow();
                assert_eq!(calls.last(), Some(&"cancel"));
                assert_eq!(calls.iter().filter(|value| **value == stage).count(), 1);
                let index = value(
                    calls
                        .iter()
                        .position(|value| *value == stage)
                        .ok_or("missing stage"),
                );
                assert_eq!(calls[index + 1..], ["cancel"]);
            }
        }
    }
    #[test]
    fn denial_missing_proof_and_expiry_never_return_approval() {
        for stage in ["arm", "ready", "authenticate", "consume"] {
            let mut port = Fake::new();
            port.refused = Some(stage);
            assert!(port.run().is_err());
            let calls = port.calls.borrow();
            assert_eq!(calls.last(), Some(&"cancel"));
            if stage != "consume" {
                assert!(!calls.contains(&"consume"));
            }
        }
        let port = Fake::new();
        port.budget.set(0);
        assert!(port.run().is_err());
        assert_eq!(*port.calls.borrow(), ["cancel"]);
    }
}
